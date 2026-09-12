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
#include "duckdb/common/unordered_set.hpp"
#include "duckdb/planner/operator/logical_projection.hpp"
#include "duckdb/planner/operator/logical_update.hpp"
#include "rls/policy_store.hpp"
#include "rls/policy_subplan.hpp"
#include "rls/policy_transaction.hpp"
#include "rls/write_check.hpp"

namespace duckdb {

//===--------------------------------------------------------------------===//
// Rewiring a bound policy expression onto a scan
//===--------------------------------------------------------------------===//

//! Makes sure every column the policy reads is part of the scan's projection, and returns the
//! resulting projection position for each of them. A table scan identifies its columns the same way
//! a policy does, by logical index, and maps them to storage itself.
static vector<idx_t> EnsureColumnsProjected(LogicalGet &get, const vector<idx_t> &referenced_columns) {
	vector<idx_t> mapping;
	for (auto column_index : referenced_columns) {
		idx_t projection_index = DConstants::INVALID_INDEX;
		for (idx_t i = 0; i < get.GetColumnIds().size(); i++) {
			if (get.GetColumnIds()[i] == ColumnIndex(column_index)) {
				projection_index = i;
				break;
			}
		}
		if (projection_index == DConstants::INVALID_INDEX) {
			get.AddColumnId(column_index);
			get.ResolveOperatorTypes();
			projection_index = get.GetColumnIds().size() - 1;
		}
		mapping.push_back(projection_index);
	}
	return mapping;
}

//! Points every column reference at the scan: the table index becomes the scan's, and the binding
//! index becomes the column's position in the scan's projection.
static void RewireOntoScan(Expression &expr, idx_t scan_table_index, const vector<idx_t> &mapping) {
	if (expr.type == ExpressionType::BOUND_COLUMN_REF) {
		auto &col_ref = expr.Cast<BoundColumnRefExpression>();
		if (col_ref.binding.column_index >= mapping.size()) {
			throw InternalException("RLS policy expression references an unmapped column binding");
		}
		col_ref.binding.table_index = scan_table_index;
		col_ref.binding.column_index = mapping[col_ref.binding.column_index];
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

//! Builds the RLS predicate for a scan following PostgreSQL semantics:
//!     (permissive_1 OR permissive_2 OR ...) AND restrictive_1 AND restrictive_2 AND ...
//! Returns a constant FALSE when no permissive policy applies to the command, so that enabling RLS
//! without granting anything denies every row instead of letting them all through.
static unique_ptr<Expression> BuildRLSPredicate(ClientContext &context, const RLSTableState &state,
                                                RLSCommand command, LogicalGet &get, TableCatalogEntry &table,
                                                const string &table_alias, idx_t scan_table_index) {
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

//===--------------------------------------------------------------------===//
// Rewriting the plan
//===--------------------------------------------------------------------===//

//! Wraps the scan in FILTER -> PROJECTION. The scan gets a fresh table index so the extra columns
//! pulled in for the predicate cannot collide with anything, and the projection republishes the
//! original table index and output width so that RLS stays invisible to the rest of the plan.
static void WrapGetWithRLSFilter(OptimizerExtensionInput &input, unique_ptr<LogicalOperator> &plan, LogicalGet &get,
                                 const RLSTableState &state, RLSCommand command, TableCatalogEntry &table) {
	idx_t original_table_index = get.table_index;
	idx_t original_output_size = get.GetColumnIds().size();

	idx_t scan_table_index = input.optimizer.binder.GenerateTableIndex();
	get.table_index = scan_table_index;

	auto predicate = BuildRLSPredicate(input.context, state, command, get, table, table.name, scan_table_index);

	auto filter = make_uniq<LogicalFilter>(std::move(predicate));
	filter->children.emplace_back(std::move(plan));
	filter->ResolveOperatorTypes();
	filter->EstimateCardinality(input.context);

	vector<unique_ptr<Expression>> projection_list;
	for (idx_t i = 0; i < original_output_size; i++) {
		projection_list.push_back(
		    make_uniq<BoundColumnRefExpression>(filter->types[i], ColumnBinding(scan_table_index, i)));
	}
	auto projection = make_uniq<LogicalProjection>(original_table_index, std::move(projection_list));
	projection->children.emplace_back(std::move(filter));
	projection->ResolveOperatorTypes();
	projection->EstimateCardinality(input.context);

	plan = std::move(projection);
}

//! A policy whose USING expression holds a subquery cannot be applied by injecting an expression,
//! so the whole scan is handed back to the binder instead.
static bool NeedsSubplan(const RLSTableState &state, RLSCommand command) {
	for (auto &policy : state.policies) {
		if (policy.AppliesTo(command) && policy.has_subquery) {
			return true;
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

//! The write operator identifies the rows it touches by their row id, so the scan feeding it is
//! the one projecting that column. A second reference to the same table - in a subquery of the
//! WHERE clause, say - carries no row id and is a read like any other.
static bool ScanFeedsWrite(const LogicalGet &get) {
	for (auto &column_id : get.GetColumnIds()) {
		if (column_id.IsRowIdColumn()) {
			return true;
		}
	}
	return false;
}

//! PostgreSQL picks the policies for a scan by what the statement does to that table: the target of
//! an UPDATE or DELETE is governed by the policies for that command, and every table the statement
//! only reads is governed by its SELECT policies.
static RLSCommand CommandForScan(const RLSPlanState &rls_state, const RLSTableKey &key, const LogicalGet &get) {
	if (rls_state.has_write_target && key == rls_state.write_target && ScanFeedsWrite(get)) {
		return rls_state.write_command;
	}
	return RLSCommand::SELECT;
}

static void ApplyRLSToQueryPlan(OptimizerExtensionInput &input, unique_ptr<LogicalOperator> &plan,
                                RLSPlanState &rls_state) {
	if (!plan) {
		return;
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
				auto command = CommandForScan(rls_state, key, get);
				if (NeedsSubplan(state, command)) {
					ReplaceScanWithPolicySubplan(input, plan, get, state, command, *table);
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
				WrapGetWithRLSFilter(input, plan, get, state, command, *table);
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
	if (!plan || IsMaintenancePlan(*plan)) {
		return;
	}
	// No try/catch here on purpose: swallowing an error would turn a broken policy into an
	// unfiltered table scan.
	RLSPlanState rls_state;
	ApplyRLSToQueryPlan(input, plan, rls_state);
	ApplyRLSWriteChecks(input, plan);
}

RLSOptimizerExtension::RLSOptimizerExtension() {
	pre_optimize_function = RLSOptimizerEntryPoint;
}

} // namespace duckdb
