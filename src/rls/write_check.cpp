#include "rls/write_check.hpp"

#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/unordered_set.hpp"
#include "duckdb/parser/statement/insert_statement.hpp"
#include "duckdb/planner/expression/bound_columnref_expression.hpp"
#include "duckdb/planner/expression/bound_constant_expression.hpp"
#include "duckdb/planner/expression_iterator.hpp"
#include "duckdb/planner/operator/logical_filter.hpp"
#include "duckdb/planner/operator/logical_projection.hpp"
#include "duckdb/planner/operator/logical_insert.hpp"
#include "duckdb/planner/operator/logical_update.hpp"
#include "rls/check_subplan.hpp"
#include "rls/policy_functions.hpp"
#include "rls/policy_predicate.hpp"
#include "rls/policy_store.hpp"
#include "rls/policy_transaction.hpp"
#include "rls/rls_optimizer.hpp"

namespace duckdb {

//===--------------------------------------------------------------------===//
// Where the new row's column values come from
//===--------------------------------------------------------------------===//

//! One entry per logical table column: the expression yielding the value the row will hold, or
//! null when the statement does not carry that column.
struct NewRowLayout {
	vector<unique_ptr<Expression>> values;
};

//! The binder hands an insert one child column per physical table column, in physical order: a
//! column the statement leaves out is projected as its DEFAULT expression rather than filled in by
//! the write. So every value the row will hold is already sitting in the child, evaluated exactly
//! once, and reading it there is what lets the check see the row that actually gets stored -
//! DEFAULTs included, even volatile ones, since the guard and the write read the same computed
//! value rather than each evaluating the expression.
static NewRowLayout LayoutForInsert(LogicalInsert &insert, LogicalOperator &child) {
	NewRowLayout layout;
	auto &columns = insert.table.GetColumns();
	layout.values.resize(columns.LogicalColumnCount());

	auto bindings = child.GetColumnBindings();
	for (auto &column : columns.Physical()) {
		auto child_index = column.Physical().index;
		if (child_index >= bindings.size()) {
			// Not the shape the binder builds. The column is left unset, and the check refuses the
			// statement rather than run against a row it cannot see in full.
			continue;
		}
		layout.values[column.Logical().index] =
		    make_uniq<BoundColumnRefExpression>(child.types[child_index], bindings[child_index]);
	}
	return layout;
}

static NewRowLayout LayoutForUpdate(LogicalUpdate &update) {
	NewRowLayout layout;
	auto &columns = update.table.GetColumns();
	layout.values.resize(columns.LogicalColumnCount());

	// The update carries one expression per SET column, in the order of update.columns: either a
	// reference into the child projection that computes the new value, or DEFAULT, which the
	// projection does not carry at all. Walking the child's outputs by position would therefore
	// shift every column after a DEFAULT onto another column's value, and RETURNING - which has the
	// binder project the whole row - shifts them too. The expressions are the mapping.
	// Columns the statement does not set keep their old value, which the child does not carry -
	// those stay null here and are reported as unsupported.
	for (idx_t i = 0; i < update.columns.size() && i < update.expressions.size(); i++) {
		auto physical = update.columns[i];
		auto logical = columns.GetColumn(physical).Logical().index;
		auto &expression = *update.expressions[i];
		if (expression.GetExpressionType() == ExpressionType::VALUE_DEFAULT) {
			if (physical.index < update.bound_defaults.size()) {
				layout.values[logical] = update.bound_defaults[physical.index]->Copy();
			}
			continue;
		}
		layout.values[logical] = expression.Copy();
	}
	return layout;
}

//! The scan an update writes through, or null when the plan does not have the shape this rewrite
//! needs. Only the scan carrying the row id feeds the write; another reference to the same table
//! inside the WHERE clause is a read.
static optional_ptr<LogicalGet> FindUpdateScan(LogicalOperator &op, const TableCatalogEntry &table) {
	if (op.type == LogicalOperatorType::LOGICAL_GET) {
		auto &get = op.Cast<LogicalGet>();
		if (get.GetTable().get() == &table && ScanFeedsWrite(get)) {
			return &get;
		}
		return nullptr;
	}
	for (auto &child : op.children) {
		auto found = FindUpdateScan(*child, table);
		if (found) {
			return found;
		}
	}
	return nullptr;
}

//! The rows reaching an update carry the new value of the columns it assigns, and nothing else. A
//! WITH CHECK reading a column the statement leaves alone therefore has nothing to look at, even
//! though the value it needs is sitting in the row being updated. This projects the rest of the row
//! into the update, exactly as the binder itself does when a statement uses RETURNING: every column
//! the statement does not set becomes an assignment of that column to its own old value.
//!
//! The update then has to go through delete + insert rather than being applied in place, which is
//! also what the binder switches to in that case: an in-place update may not touch a column an
//! index covers, and the row now nominally assigns every column.
//!
//! Returns false when the plan is not shaped the way the binder builds an update, leaving the
//! caller to refuse the statement rather than check it against an incomplete row.
static bool CompleteUpdateRow(LogicalUpdate &update) {
	if (update.children.empty() || update.children[0]->type != LogicalOperatorType::LOGICAL_PROJECTION) {
		return false;
	}
	auto &proj = update.children[0]->Cast<LogicalProjection>();
	auto get = FindUpdateScan(proj, update.table);
	if (!get) {
		return false;
	}

	auto &columns = update.table.GetColumns();
	physical_index_set_t assigned;
	for (auto &physical : update.columns) {
		assigned.insert(physical);
	}

	// The binder projects the row id after the new values, and the update operator reads it off the
	// end of its input, so the columns being added have to go in ahead of it. Everything the update
	// already references sits before that point, so those bindings are left alone.
	idx_t insert_at = 0;
	for (auto &expression : update.expressions) {
		if (expression->GetExpressionType() != ExpressionType::BOUND_COLUMN_REF) {
			continue;
		}
		auto &binding = expression->Cast<BoundColumnRefExpression>().BindingMutable();
		if (binding.table_index == proj.table_index) {
			insert_at = MaxValue<idx_t>(insert_at, binding.column_index + 1);
		}
	}

	auto first_inserted = insert_at;
	for (auto &column : columns.Physical()) {
		if (assigned.count(column.Physical()) > 0) {
			continue;
		}
		auto position = EnsureScanProjectsColumn(*get, column.Logical().index);
		update.expressions.push_back(
		    make_uniq<BoundColumnRefExpression>(column.Type(), ColumnBinding(proj.table_index, ProjectionIndex(insert_at))));
		proj.expressions.insert(
		    proj.expressions.begin() + NumericCast<int64_t>(insert_at),
		    make_uniq<BoundColumnRefExpression>(column.Type(), ColumnBinding(get->table_index, ProjectionIndex(position))));
		update.columns.push_back(column.Physical());
		insert_at++;
	}
	auto added = insert_at - first_inserted;
	// update.old_row_columns holds absolute positions into this same projection - see
	// Binder::BindOldRowCapture, which pushes proj.expressions.size() for each column of the
	// pre-update image it appends after the SET expressions and before the row id. The loop above
	// spliced `added` columns into the projection starting at first_inserted, which shifted
	// everything already sitting at or after that point right by `added`; the recorded positions
	// have to shift the same way, or they name whatever now sits one or more slots to their left.
	// This is a tripwire for the day DuckDB supports UPDATE ... FOR EACH ROW triggers (see
	// IsUnhandledWriteOperator): capture_old_rows is only ever set by trigger expansion, and this
	// build refuses that statement outright in bind_create.cpp, so old_row_columns is always empty
	// today and this loop never runs.
	for (auto &position : update.old_row_columns) {
		if (position >= first_inserted) {
			position += added;
		}
	}
	proj.ResolveOperatorTypes();
	update.update_is_del_and_insert = true;
	return true;
}

//===--------------------------------------------------------------------===//
// Building the check predicate
//===--------------------------------------------------------------------===//

//! Replaces each column reference in a freshly bound policy expression with the expression that
//! produces that column's new value.
static void RewireOntoNewRow(unique_ptr<Expression> &expr, const vector<idx_t> &referenced_columns,
                             const NewRowLayout &layout, TableCatalogEntry &table, const string &policy_name) {
	if (expr->GetExpressionType() == ExpressionType::BOUND_COLUMN_REF) {
		auto &col_ref = expr->Cast<BoundColumnRefExpression>();
		if (col_ref.BindingMutable().column_index >= referenced_columns.size()) {
			throw InternalException("RLS check expression references an unmapped column binding");
		}
		auto logical_index = referenced_columns[col_ref.BindingMutable().column_index];
		auto &column = table.GetColumns().GetColumn(LogicalIndex(logical_index));
		if (logical_index >= layout.values.size() || !layout.values[logical_index]) {
			// Refusing is the safe answer: evaluating the check without this column would silently
			// weaken it.
			throw NotImplementedException(
			    "RLS policy '%s' on table '%s' checks column '%s', which this statement does not "
			    "provide a new value for. Include the column in the statement, or scope the policy "
			    "to the commands it can be checked for.",
			    policy_name, table.name.GetIdentifierName(), column.Name());
		}
		expr = layout.values[logical_index]->Copy();
		return;
	}
	ExpressionIterator::EnumerateChildren(*expr, [&](unique_ptr<Expression> &child) {
		RewireOntoNewRow(child, referenced_columns, layout, table, policy_name);
	});
}

//! Combines the applicable WITH CHECK expressions the same way the read path combines USING:
//! permissive OR-ed, restrictive AND-ed on top, and a constant FALSE when nothing grants the
//! write.
static unique_ptr<Expression> BuildCheckPredicate(ClientContext &context, const RLSTableState &state,
                                                  RLSCommand command, TableCatalogEntry &table,
                                                  const NewRowLayout &layout) {
	return CombineRLSPolicies<unique_ptr<Expression>>(
	    state, command,
	    [&](const RLSPolicy &policy) -> unique_ptr<Expression> {
		    // PostgreSQL falls back to the USING expression when a policy declares no WITH CHECK,
		    // so that a policy cannot be used to write rows it would then hide. A subquery in
		    // either one never reaches here - CheckNeedsSubplan routes the whole predicate to the
		    // binder instead.
		    auto &expression = policy.check_expr.empty() ? policy.using_expr : policy.check_expr;
		    auto bound = BindRLSExpression(context, expression, table.name.GetIdentifierName(), table.GetColumns());
		    RewireOntoNewRow(bound.expression, bound.referenced_columns, layout, table, policy.name);
		    return std::move(bound.expression);
	    },
	    RLSCombineWith, make_uniq<BoundConstantExpression>(Value::BOOLEAN(false)));
}

//! For an UPDATE, the rows that reach the write have already passed the read filter, which was
//! built from the very same set of policies. So when no policy declares an explicit WITH CHECK and
//! the statement assigns none of the columns their USING expressions read, the new row satisfies
//! the policies for exactly the reason the old one did, and there is nothing left to evaluate.
//! This is what lets UPDATE touch unrelated columns without carrying the old values of the ones
//! the policies depend on.
static bool UpdateNeedsCheck(ClientContext &context, const RLSTableState &state, TableCatalogEntry &table,
                             const LogicalUpdate &update) {
	auto &columns = table.GetColumns();

	unordered_set<idx_t> assigned;
	for (auto &physical : update.columns) {
		assigned.insert(columns.GetColumn(physical).Logical().index);
	}

	for (auto &policy : state.policies) {
		if (!policy.AppliesTo(RLSCommand::UPDATE)) {
			continue;
		}
		// An explicit WITH CHECK can be stricter than USING, so passing the read filter says
		// nothing about it and it always has to be evaluated.
		if (!policy.check_expr.empty()) {
			return true;
		}
		auto bound = BindRLSExpression(context, policy.using_expr, table.name.GetIdentifierName(), columns, true);
		for (auto referenced : bound.referenced_columns) {
			if (assigned.count(referenced) > 0) {
				return true;
			}
		}
	}
	return false;
}

//! Logical indices of every column read by the checks that will actually be evaluated.
static unordered_set<idx_t> ColumnsTheChecksRead(ClientContext &context, const RLSTableState &state,
                                                 TableCatalogEntry &table, RLSCommand command) {
	unordered_set<idx_t> checked;
	for (auto &policy : state.policies) {
		if (!policy.AppliesTo(command)) {
			continue;
		}
		auto &expression = policy.check_expr.empty() ? policy.using_expr : policy.check_expr;
		auto bound = BindRLSExpression(context, expression, table.name.GetIdentifierName(), table.GetColumns(), true);
		for (auto column : bound.referenced_columns) {
			checked.insert(column);
		}
	}
	return checked;
}

//! Whether the update already assigns every column its checks read.
static bool UpdateCarriesCheckedColumns(ClientContext &context, const RLSTableState &state, TableCatalogEntry &table,
                                        const LogicalUpdate &update) {
	auto &columns = table.GetColumns();
	unordered_set<idx_t> assigned;
	for (auto &physical : update.columns) {
		assigned.insert(columns.GetColumn(physical).Logical().index);
	}
	for (auto checked : ColumnsTheChecksRead(context, state, table, RLSCommand::UPDATE)) {
		if (assigned.count(checked) == 0) {
			return false;
		}
	}
	return true;
}

//===--------------------------------------------------------------------===//
// Rewriting the plan
//===--------------------------------------------------------------------===//

//! Inserts the guard between the write operator and its source. The guard is the predicate of a
//! filter that passes every row, so the write operator's input shape is untouched.
static void GuardWriteSource(ClientContext &context, LogicalOperator &write, TableCatalogEntry &table,
                             unique_ptr<Expression> predicate) {
	auto guard = MakeRLSCheckGuard(std::move(predicate), table.name.GetIdentifierName());
	auto filter = make_uniq<LogicalFilter>(std::move(guard));
	filter->children.emplace_back(std::move(write.children[0]));
	filter->ResolveOperatorTypes();
	filter->EstimateCardinality(context);
	write.children[0] = std::move(filter);
}

void ApplyRLSWriteChecks(OptimizerExtensionInput &input, unique_ptr<LogicalOperator> &plan) {
	if (!plan) {
		return;
	}

	if (plan->type == LogicalOperatorType::LOGICAL_INSERT || plan->type == LogicalOperatorType::LOGICAL_UPDATE) {
		auto is_insert = plan->type == LogicalOperatorType::LOGICAL_INSERT;
		auto &table = is_insert ? plan->Cast<LogicalInsert>().table : plan->Cast<LogicalUpdate>().table;

		RLSTableState state;
		if (!plan->children.empty() &&
		    RLSTransactionState::Get(input.context)
		        .TryGetEnabledState(input.context, RLSTableKeyFor(table), state)) {
			// The ON CONFLICT branch updates the conflicting row inside the insert operator, against
			// the table itself: there is no scan to filter, so the row it overwrites need not have
			// been visible, and the new row it forms is not the tuple the check was built for. The
			// parser turns INSERT OR REPLACE into the same thing. Neither can be enforced, so
			// neither is allowed to run.
			if (is_insert && plan->Cast<LogicalInsert>().on_conflict_info.action_type == OnConflictAction::UPDATE) {
				throw NotImplementedException(
				    "INSERT ... ON CONFLICT DO UPDATE, and the INSERT OR REPLACE it also backs, modify the "
				    "conflicting row inside the insert itself, where row-level security on table '%s' can be "
				    "applied neither as a filter nor as a check. Use a plain INSERT, an UPDATE, or ON CONFLICT "
				    "DO NOTHING.",
				    table.name.GetIdentifierName());
			}
			if (is_insert || UpdateNeedsCheck(input.context, state, table, plan->Cast<LogicalUpdate>())) {
				if (!is_insert) {
					auto &update = plan->Cast<LogicalUpdate>();
					if (!UpdateCarriesCheckedColumns(input.context, state, table, update)) {
						// A failure here leaves the row incomplete, which RewireOntoNewRow reports
						// against the column it could not find a value for.
						CompleteUpdateRow(update);
					}
				}
				auto &child = *plan->children[0];
				// Operator types are not resolved this early in optimization, and the layout needs
				// the child's output types to build column references against it.
				child.ResolveOperatorTypes();
				auto layout = is_insert ? LayoutForInsert(plan->Cast<LogicalInsert>(), child)
				                        : LayoutForUpdate(plan->Cast<LogicalUpdate>());
				auto command = is_insert ? RLSCommand::INSERT : RLSCommand::UPDATE;
				if (CheckNeedsSubplan(state, command)) {
					// A subquery has to be planned by the binder, so the whole predicate goes back
					// to it and the row being written takes the table's place in the result. The
					// two paths are not combined on purpose: one predicate built one way keeps the
					// permissive OR / restrictive AND semantics in a single place.
					GuardWriteSourceWithCheckSubplan(input, *plan, table, state, command, layout.values);
				} else {
					auto predicate = BuildCheckPredicate(input.context, state, command, table, layout);
					GuardWriteSource(input.context, *plan, table, std::move(predicate));
				}
			}
		}
	}

	for (auto &child : plan->children) {
		ApplyRLSWriteChecks(input, child);
	}
}

} // namespace duckdb
