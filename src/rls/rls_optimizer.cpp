#include "rls/rls_optimizer.hpp"

#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/optimizer/optimizer.hpp"
#include "duckdb/planner/binder.hpp"
#include "duckdb/planner/expression/bound_columnref_expression.hpp"
#include "duckdb/planner/expression/bound_conjunction_expression.hpp"
#include "duckdb/planner/expression/bound_constant_expression.hpp"
#include "duckdb/planner/expression_iterator.hpp"
#include "duckdb/planner/logical_operator.hpp"
#include "duckdb/planner/operator/logical_filter.hpp"
#include "duckdb/planner/operator/logical_delete.hpp"
#include "duckdb/planner/operator/logical_get.hpp"
#include "duckdb/planner/operator/logical_merge_into.hpp"
#include "duckdb/common/enum_util.hpp"
#include "duckdb/common/unordered_set.hpp"
#include "duckdb/planner/operator/logical_projection.hpp"
#include "duckdb/planner/operator/logical_update.hpp"
#include "rls/policy_store.hpp"
#include "rls/policy_subplan.hpp"
#include "rls/policy_transaction.hpp"
#include "rls/principal.hpp"
#include "rls/write_check.hpp"

namespace duckdb {

//===--------------------------------------------------------------------===//
// Rewiring a bound policy expression onto a scan
//===--------------------------------------------------------------------===//

idx_t EnsureScanProjectsColumn(LogicalGet &get, idx_t column_index) {
	for (idx_t i = 0; i < get.GetColumnIds().size(); i++) {
		if (get.GetColumnIds()[i] == ColumnIndex(column_index)) {
			return i;
		}
	}
	get.AddColumnId(column_index);
	get.ResolveOperatorTypes();
	return get.GetColumnIds().size() - 1;
}

//! Positions in the scan's output of every column the policy reads, projecting what is missing.
static vector<idx_t> EnsureColumnsProjected(LogicalGet &get, const vector<idx_t> &referenced_columns) {
	vector<idx_t> mapping;
	for (auto column_index : referenced_columns) {
		mapping.push_back(EnsureScanProjectsColumn(get, column_index));
	}
	return mapping;
}

//! Points every column reference at the scan: the table index becomes the scan's, and the binding
//! index becomes the column's position in the scan's projection.
static void RewireOntoScan(Expression &expr, TableIndex scan_table_index, const vector<idx_t> &mapping) {
	if (expr.GetExpressionType() == ExpressionType::BOUND_COLUMN_REF) {
		auto &col_ref = expr.Cast<BoundColumnRefExpression>();
		if (col_ref.BindingMutable().column_index >= mapping.size()) {
			throw InternalException("RLS policy expression references an unmapped column binding");
		}
		col_ref.BindingMutable().table_index = scan_table_index;
		col_ref.BindingMutable().column_index = ProjectionIndex(mapping[col_ref.BindingMutable().column_index]);
	}
	ExpressionIterator::EnumerateChildren(
	    expr, [&](Expression &child) { RewireOntoScan(child, scan_table_index, mapping); });
}

//===--------------------------------------------------------------------===//
// Building the predicate
//===--------------------------------------------------------------------===//

static unique_ptr<Expression> CombineWith(unique_ptr<Expression> left, unique_ptr<Expression> right,
                                          ExpressionType conjunction) {
	if (!left) {
		return right;
	}
	if (!right) {
		return left;
	}
	return make_uniq<BoundConjunctionExpression>(conjunction, std::move(left), std::move(right));
}

//! Builds the predicate for one command following PostgreSQL semantics:
//!     (permissive_1 OR permissive_2 OR ...) AND restrictive_1 AND restrictive_2 AND ...
//! Returns a constant FALSE when no permissive policy applies to the command, so that enabling RLS
//! without granting anything denies every row instead of letting them all through.
static unique_ptr<Expression> BuildCommandPredicate(ClientContext &context, const RLSTableState &state,
                                                    RLSCommand command, LogicalGet &get, TableCatalogEntry &table,
                                                    const string &table_alias, TableIndex scan_table_index) {
	unique_ptr<Expression> permissive;
	unique_ptr<Expression> restrictive;
	bool has_permissive = false;

	for (auto &policy : state.policies) {
		if (!policy.AppliesTo(command)) {
			continue;
		}
		// Deliberately not guarded by try/catch: a policy that no longer binds - because a column
		// was renamed or dropped, say - has to fail the query rather than silently stop filtering.
		auto bound = BindRLSExpression(context, policy.using_expr, table_alias, table.GetColumns());
		auto mapping = EnsureColumnsProjected(get, bound.referenced_columns);
		RewireOntoScan(*bound.expression, scan_table_index, mapping);

		if (policy.permissive) {
			has_permissive = true;
			permissive =
			    CombineWith(std::move(permissive), std::move(bound.expression), ExpressionType::CONJUNCTION_OR);
		} else {
			restrictive =
			    CombineWith(std::move(restrictive), std::move(bound.expression), ExpressionType::CONJUNCTION_AND);
		}
	}

	if (!has_permissive) {
		return make_uniq<BoundConstantExpression>(Value::BOOLEAN(false));
	}
	return CombineWith(std::move(permissive), std::move(restrictive), ExpressionType::CONJUNCTION_AND);
}

//! A scan can be governed by more than one command's policies at once: the rows an UPDATE or
//! DELETE touches are also rows it reads. Each command's policies are combined on their own and
//! the results AND-ed, so that a permissive UPDATE policy cannot widen what SELECT allows - which
//! is exactly what merging the two policy lists into one OR would have done.
static unique_ptr<Expression> BuildRLSPredicate(ClientContext &context, const RLSTableState &state,
                                                const vector<RLSCommand> &commands, LogicalGet &get,
                                                TableCatalogEntry &table, const string &table_alias,
                                                TableIndex scan_table_index) {
	unique_ptr<Expression> predicate;
	for (auto command : commands) {
		auto part = BuildCommandPredicate(context, state, command, get, table, table_alias, scan_table_index);
		predicate = CombineWith(std::move(predicate), std::move(part), ExpressionType::CONJUNCTION_AND);
	}
	return predicate;
}

//===--------------------------------------------------------------------===//
// Rewriting the plan
//===--------------------------------------------------------------------===//

//! Wraps the scan in FILTER -> PROJECTION. The scan gets a fresh table index so the extra columns
//! pulled in for the predicate cannot collide with anything, and the projection republishes the
//! original table index and output width so that RLS stays invisible to the rest of the plan.
static void WrapGetWithRLSFilter(OptimizerExtensionInput &input, unique_ptr<LogicalOperator> &plan, LogicalGet &get,
                                 const RLSTableState &state, const vector<RLSCommand> &commands,
                                 TableCatalogEntry &table) {
	auto original_table_index = get.table_index;
	idx_t original_output_size = get.GetColumnIds().size();

	auto scan_table_index = input.optimizer.binder.GenerateTableIndex();
	get.table_index = scan_table_index;

	auto predicate = BuildRLSPredicate(input.context, state, commands, get, table, table.name.GetIdentifierName(), scan_table_index);

	auto filter = make_uniq<LogicalFilter>(std::move(predicate));
	filter->children.emplace_back(std::move(plan));
	filter->ResolveOperatorTypes();
	filter->EstimateCardinality(input.context);

	vector<unique_ptr<Expression>> projection_list;
	for (idx_t i = 0; i < original_output_size; i++) {
		projection_list.push_back(
		    make_uniq<BoundColumnRefExpression>(filter->types[i], ColumnBinding(scan_table_index, ProjectionIndex(i))));
	}
	auto projection = make_uniq<LogicalProjection>(original_table_index, std::move(projection_list));
	projection->children.emplace_back(std::move(filter));
	projection->ResolveOperatorTypes();
	projection->EstimateCardinality(input.context);

	plan = std::move(projection);
}

//! A policy whose USING expression holds a subquery cannot be applied by injecting an expression,
//! so the whole scan is handed back to the binder instead.
static bool NeedsSubplan(const RLSTableState &state, const vector<RLSCommand> &commands) {
	for (auto &policy : state.policies) {
		if (!policy.has_subquery) {
			continue;
		}
		for (auto command : commands) {
			if (policy.AppliesTo(command)) {
				return true;
			}
		}
	}
	return false;
}

//! Carried down the plan so that a policy expanded into a sub-plan does not get its own scan
//! filtered again, which would not terminate, and so that each scan is filtered for the command
//! that actually reaches it.
struct RLSPlanState {
	//! Set while descending into an UPDATE or DELETE: the table being written and the command
	//! governing it. Every other table in the plan is only read from.
	bool has_write_target = false;
	RLSTableKey write_target;
	RLSCommand write_command = RLSCommand::SELECT;
	//! Tables whose policy we are currently inside. Scans of these are left alone.
	unordered_set<RLSTableKey, RLSTableKeyHash> expanding;
};

bool ScanFeedsWrite(const LogicalGet &get) {
	for (auto &column_id : get.GetColumnIds()) {
		if (column_id.IsRowIdColumn()) {
			return true;
		}
	}
	return false;
}

//! PostgreSQL picks the policies for a scan by what the statement does to that table: the target of
//! an UPDATE or DELETE is governed by the policies for that command, and every table the statement
//! only reads is governed by its SELECT policies. An UPDATE or DELETE does both - it reads the rows
//! it is about to change - so its target scan is governed by both, as in PostgreSQL, where a row
//! the SELECT policies hide cannot be updated, deleted, or handed back through RETURNING.
//!
//! One deliberate difference: PostgreSQL adds the SELECT policies only when the statement actually
//! reads, which it decides from the presence of a WHERE clause or a RETURNING list. That is not
//! legible from the plan an optimizer extension is handed, so they are always added. An
//! `UPDATE t SET c = 1` with no WHERE therefore reaches only the rows the SELECT policies admit,
//! where PostgreSQL would reach every row the UPDATE policies admit. The difference is in the
//! restrictive direction, which is the one this extension errs in everywhere else.
static vector<RLSCommand> CommandsForScan(const RLSPlanState &rls_state, const RLSTableKey &key,
                                          const LogicalGet &get) {
	if (rls_state.has_write_target && key == rls_state.write_target && ScanFeedsWrite(get)) {
		return {rls_state.write_command, RLSCommand::SELECT};
	}
	return {RLSCommand::SELECT};
}

//! LogicalOperatorType reserves [100, 124] for data modification; this build knows INSERT, DELETE,
//! UPDATE and MERGE INTO in that range. An operator that lands there in some later DuckDB writes
//! rows through a path with no WITH CHECK behind it, and would otherwise fall into the generic
//! descent below: read filters applied to its scans, nothing at all applied to what it writes.
//! Failing the query is the only safe default, and it converts a silent hole into an error the
//! first time such a statement is run.
static bool IsUnhandledWriteOperator(LogicalOperatorType type) {
	auto value = static_cast<uint8_t>(type);
	if (value < 100 || value > 124) {
		return false;
	}
	return type != LogicalOperatorType::LOGICAL_INSERT && type != LogicalOperatorType::LOGICAL_DELETE &&
	       type != LogicalOperatorType::LOGICAL_UPDATE && type != LogicalOperatorType::LOGICAL_MERGE_INTO;
}

//! A merge decides per source row whether to insert, update or delete, and carries out all three
//! inside one operator against the table itself. There is no scan to filter, so the row it
//! overwrites need not have been visible, and no single new-row layout to build a check against.
//! The parser also plans INSERT ... ON CONFLICT DO UPDATE as one of these. Neither can be
//! enforced, so neither is allowed to run against a protected table - but a merge into a table
//! with no policies is an ordinary statement, and its reads are filtered like any other.
static void RefuseMergeIntoProtectedTable(OptimizerExtensionInput &input, LogicalMergeInto &merge) {
	RLSTableState state;
	if (!RLSTransactionState::Get(input.context)
	         .TryGetEnabledState(input.context, RLSTableKeyFor(merge.table), state)) {
		return;
	}
	throw NotImplementedException(
	    "MERGE INTO, and the INSERT ... ON CONFLICT DO UPDATE that is planned as one, modify the matching "
	    "row inside the merge itself, where row-level security on table '%s' can be applied neither as a "
	    "filter nor as a check. Use a plain INSERT, an UPDATE, a DELETE, or ON CONFLICT DO NOTHING.",
	    merge.table.name.GetIdentifierName());
}

static void ApplyRLSToQueryPlan(OptimizerExtensionInput &input, unique_ptr<LogicalOperator> &plan,
                                RLSPlanState &rls_state) {
	if (!plan) {
		return;
	}

	if (IsUnhandledWriteOperator(plan->type)) {
		throw NotImplementedException(
		    "row-level security cannot be enforced on %s: this statement modifies rows through a path this "
		    "extension does not know how to check. Disable row-level security on the tables involved to run it.",
		    EnumUtil::ToString(plan->type));
	}
	if (plan->type == LogicalOperatorType::LOGICAL_MERGE_INTO) {
		RefuseMergeIntoProtectedTable(input, plan->Cast<LogicalMergeInto>());
	}

	// The command a plan performs is not readable off its root: a RETURNING clause leaves a
	// projection on top of the write, and an UPDATE or DELETE reads other tables besides the one it
	// writes. So the write operator itself is what marks its target.
	if (plan->type == LogicalOperatorType::LOGICAL_UPDATE || plan->type == LogicalOperatorType::LOGICAL_DELETE) {
		auto is_update = plan->type == LogicalOperatorType::LOGICAL_UPDATE;
		auto &table = is_update ? plan->Cast<LogicalUpdate>().table : plan->Cast<LogicalDelete>().table;

		auto saved_has_target = rls_state.has_write_target;
		auto saved_target = rls_state.write_target;
		auto saved_command = rls_state.write_command;

		rls_state.has_write_target = true;
		rls_state.write_target = RLSTableKeyFor(table);
		rls_state.write_command = is_update ? RLSCommand::UPDATE : RLSCommand::DELETE;
		for (auto &child : plan->children) {
			ApplyRLSToQueryPlan(input, child, rls_state);
		}

		rls_state.has_write_target = saved_has_target;
		rls_state.write_target = saved_target;
		rls_state.write_command = saved_command;
		return;
	}

	if (plan->type == LogicalOperatorType::LOGICAL_GET) {
		auto &get = plan->Cast<LogicalGet>();
		// Keyed off the bound catalog entry rather than the scan function name, so that index scans
		// and scans into attached databases are covered too.
		auto table = get.GetTable();
		if (table) {
			auto key = RLSTableKeyFor(*table);
			RLSTableState state;
			if (rls_state.expanding.count(key) == 0 &&
			    RLSTransactionState::Get(input.context).TryGetEnabledState(input.context, key, state)) {
				auto commands = CommandsForScan(rls_state, key, get);
				if (NeedsSubplan(state, commands)) {
					ReplaceScanWithPolicySubplan(input, plan, get, state, commands, *table);
					// The sub-plan scans this table itself; filtering that scan would recurse
					// forever. Other protected tables the policy reads do get their own policies
					// applied, so descend with this one held back.
					rls_state.expanding.insert(key);
					for (auto &child : plan->children) {
						ApplyRLSToQueryPlan(input, child, rls_state);
					}
					rls_state.expanding.erase(key);
					return;
				}
				WrapGetWithRLSFilter(input, plan, get, state, commands, *table);
				// plan now points at the projection just built; its child is the scan we already
				// handled, so there is nothing left to descend into here.
				return;
			}
		}
	}

	for (auto &child : plan->children) {
		ApplyRLSToQueryPlan(input, child, rls_state);
	}
}

//! Some statements scan a table to maintain physical structures rather than to hand rows to a
//! user. Filtering those would corrupt the structure - an index built over the rows one session
//! happens to see would be wrong for every other session - so RLS stays out of the way, exactly
//! as PostgreSQL keeps index maintenance outside of row security.
static bool IsMaintenancePlan(const LogicalOperator &plan) {
	switch (plan.type) {
	case LogicalOperatorType::LOGICAL_CREATE_INDEX:
	case LogicalOperatorType::LOGICAL_ALTER:
	case LogicalOperatorType::LOGICAL_VACUUM:
		return true;
	default:
		return false;
	}
}

static void RLSOptimizerEntryPoint(OptimizerExtensionInput &input, unique_ptr<LogicalOperator> &plan) {
	// Ahead of every early return below: what OnFinalizePrepare needs to know is whether this pass
	// was reached at all, not whether it found anything to do. If extension optimizers are switched
	// off database-wide after the query began, this line is what never runs.
	RLSTransactionState::Get(input.context).MarkEnforcementRan();

	if (!plan || IsMaintenancePlan(*plan)) {
		return;
	}
	// A single early return, ahead of both the write checks and the read filters, so that bypassing
	// is all or nothing: either the whole pass runs or the plan is left exactly as DuckDB built it.
	// There is no partial state for a half-applied bypass to leave behind.
	if (RLSMayBypass(input.context)) {
		return;
	}
	// No try/catch here on purpose: swallowing an error would turn a broken policy into an
	// unfiltered table scan.
	// The write checks go first: completing the row an update checks means adding columns to the
	// scan that feeds it, which the read filter is about to wrap behind a projection of its own.
	ApplyRLSWriteChecks(input, plan);
	RLSPlanState rls_state;
	ApplyRLSToQueryPlan(input, plan, rls_state);
}

RLSOptimizerExtension::RLSOptimizerExtension() {
	pre_optimize_function = RLSOptimizerEntryPoint;
}

} // namespace duckdb
