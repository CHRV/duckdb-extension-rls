#include "rls/rls_planner.hpp"

#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/planner/binder.hpp"
#include "duckdb/planner/expression/bound_columnref_expression.hpp"
#include "duckdb/planner/expression/bound_subquery_expression.hpp"
#include "duckdb/planner/expression_iterator.hpp"
#include "duckdb/planner/logical_operator.hpp"
#include "duckdb/planner/logical_operator_visitor.hpp"
#include "duckdb/planner/operator/logical_filter.hpp"
#include "duckdb/planner/operator/logical_delete.hpp"
#include "duckdb/planner/operator/logical_get.hpp"
#include "duckdb/planner/operator/logical_insert.hpp"
#include "duckdb/planner/operator/logical_create.hpp"
#include "duckdb/planner/operator/logical_create_index.hpp"
#include "duckdb/planner/operator/logical_create_table.hpp"
#include "duckdb/planner/operator/logical_alter.hpp"
#include "duckdb/planner/operator/logical_drop.hpp"
#include "duckdb/planner/operator/logical_merge_into.hpp"
#include "duckdb/common/enum_util.hpp"
#include "duckdb/common/unordered_set.hpp"
#include "duckdb/planner/operator/logical_copy_database.hpp"
#include "duckdb/planner/operator/logical_projection.hpp"
#include "duckdb/planner/operator/logical_update.hpp"
#include "rls/policy_dependencies.hpp"
#include "rls/policy_persistence.hpp"
#include "rls/policy_predicate.hpp"
#include "rls/policy_drop.hpp"
#include "rls/policy_rename.hpp"
#include "rls/policy_store.hpp"
#include "rls/policy_subplan.hpp"
#include "rls/policy_transaction.hpp"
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
	ExpressionIterator::EnumerateChildren(expr,
	                                      [&](Expression &child) { RewireOntoScan(child, scan_table_index, mapping); });
}

//===--------------------------------------------------------------------===//
// Building the predicate
//===--------------------------------------------------------------------===//

//! Builds the predicate for one command following PostgreSQL semantics:
//!     (permissive_1 OR permissive_2 OR ...) AND restrictive_1 AND restrictive_2 AND ...
//! Returns a constant FALSE when no permissive policy applies to the command, so that enabling RLS
//! without granting anything denies every row instead of letting them all through.
static unique_ptr<Expression> BuildCommandPredicate(ClientContext &context, const RLSTableState &state,
                                                    RLSCommand command, LogicalGet &get, TableCatalogEntry &table,
                                                    const string &table_alias, TableIndex scan_table_index) {
	return CombineRLSExpressions(state, command, [&](const RLSPolicy &policy) -> unique_ptr<Expression> {
		// Deliberately not guarded by try/catch: a policy that no longer binds - because a
		// column was renamed or dropped, say - has to fail the query rather than silently stop
		// filtering.
		auto bound = BindRLSExpression(context, policy.using_expr, table_alias, table.GetColumns());
		auto mapping = EnsureColumnsProjected(get, bound.referenced_columns);
		RewireOntoScan(*bound.expression, scan_table_index, mapping);
		return std::move(bound.expression);
	});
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
		predicate = RLSCombineWith(std::move(predicate), std::move(part), ExpressionType::CONJUNCTION_AND);
	}
	return predicate;
}

//===--------------------------------------------------------------------===//
// Rewriting the plan
//===--------------------------------------------------------------------===//

//! Wraps the scan in FILTER -> PROJECTION. The scan gets a fresh table index so the extra columns
//! pulled in for the predicate cannot collide with anything, and the projection republishes the
//! original table index and output width so that RLS stays invisible to the rest of the plan.
static void WrapGetWithRLSFilter(PlannerExtensionInput &input, unique_ptr<LogicalOperator> &plan, LogicalGet &get,
                                 const RLSTableState &state, const vector<RLSCommand> &commands,
                                 TableCatalogEntry &table) {
	auto original_table_index = get.table_index;
	// What the rest of the plan reads from the scan: one binding even for a scan projecting nothing.
	idx_t original_output_size = get.GetColumnBindings().size();

	auto scan_table_index = input.binder.GenerateTableIndex();
	get.table_index = scan_table_index;

	auto predicate =
	    BuildRLSPredicate(input.context, state, commands, get, table, table.name.GetIdentifierName(), scan_table_index);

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

	plan = RLSSecureBoundary(input.context, table, state, commands, std::move(projection));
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
	explicit RLSPlanState(RLSTransactionState &transaction) : transaction(transaction) {
	}
	//! The connection's state, fetched once for the whole walk rather than at every node.
	RLSTransactionState &transaction;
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
//! legible from the bound plan this pass is handed, so they are always added. An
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
//! UPDATE, MERGE INTO and TRIGGER in that range. An operator that lands there in some later DuckDB
//! writes rows through a path with no WITH CHECK behind it, and would otherwise fall into the generic
//! descent below: read filters applied to its scans, nothing at all applied to what it writes.
//! Failing the query is the only safe default, and it converts a silent hole into an error the
//! first time such a statement is run.
//!
//! A TRIGGER writes nothing itself: its children are the statement that fired it and the trigger
//! body, both ordinary plans the descent reaches. The planner turns it into a dependent join right
//! after this pass.
static bool IsUnhandledWriteOperator(LogicalOperatorType type) {
	auto value = static_cast<uint8_t>(type);
	if (value < 100 || value > 124) {
		return false;
	}
	switch (type) {
	case LogicalOperatorType::LOGICAL_INSERT:
	case LogicalOperatorType::LOGICAL_DELETE:
	case LogicalOperatorType::LOGICAL_UPDATE:
	case LogicalOperatorType::LOGICAL_MERGE_INTO:
	case LogicalOperatorType::LOGICAL_TRIGGER:
		return false;
	default:
		return true;
	}
}

//! A merge decides per source row whether to insert, update or delete, and carries out all three
//! inside one operator against the table itself. There is no scan to filter, so the row it
//! overwrites need not have been visible, and no single new-row layout to build a check against.
//! The parser also plans INSERT ... ON CONFLICT DO UPDATE as one of these. Neither can be
//! enforced, so neither is allowed to run against a protected table - but a merge into a table
//! with no policies is an ordinary statement, and its reads are filtered like any other.
static void RefuseMergeIntoProtectedTable(PlannerExtensionInput &input, RLSTransactionState &transaction,
                                          LogicalMergeInto &merge) {
	RLSTableState state;
	if (!transaction.TryGetEnabledState(input.context, merge.table, state)) {
		return;
	}
	throw NotImplementedException(
	    "MERGE INTO, and the INSERT ... ON CONFLICT DO UPDATE that is planned as one, modify the matching "
	    "row inside the merge itself, where row-level security on table '%s' can be applied neither as a "
	    "filter nor as a check. Use a plain INSERT, an UPDATE, a DELETE, or ON CONFLICT DO NOTHING.",
	    merge.table.name.GetIdentifierName());
}

//! The operation log is an ordinary table in an ordinary schema, which is what lets it be checkpointed
//! and reopened - and also what would let a query put something in its place before the extension
//! gets there: a table this build cannot read, which refuses every table of that database from the
//! next open, or another kind of entry under the log's name, which stops policies being written down.
//! Nothing in the schema is the user's, so nothing is created in it from SQL; the extension creates
//! its own through the catalog, not by planning a statement, so this never stands in its way. Another
//! build, or DuckDB without the extension, can still write there, which is why reading the log
//! tolerates what it finds.
//!
//! Every operator type is listed, with no default, and a missing one is a compile error: a DuckDB
//! upgrade that adds a way to create catalog entries fails the build until it is classified here,
//! rather than letting it create in the log's schema unnoticed. A secret is not schema-scoped.
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic error "-Wswitch"
#endif
static bool CreatesInThePolicyLogSchema(LogicalOperator &plan) {
	switch (plan.type) {
	case LogicalOperatorType::LOGICAL_CREATE_TABLE:
		return RLSIsPolicyLogSchema(plan.Cast<LogicalCreateTable>().schema.name.GetIdentifierName());
	case LogicalOperatorType::LOGICAL_CREATE_INDEX:
		return RLSIsPolicyLogSchema(plan.Cast<LogicalCreateIndex>().table.ParentSchema().name.GetIdentifierName());
	case LogicalOperatorType::LOGICAL_CREATE_SCHEMA:
	case LogicalOperatorType::LOGICAL_CREATE_VIEW:
	case LogicalOperatorType::LOGICAL_CREATE_SEQUENCE:
	case LogicalOperatorType::LOGICAL_CREATE_MACRO:
	case LogicalOperatorType::LOGICAL_CREATE_TYPE:
	case LogicalOperatorType::LOGICAL_CREATE_TRIGGER: {
		// A schema carries its own name in the Schema() slot and is bound with no parent schema.
		auto &create = plan.Cast<LogicalCreate>();
		auto &schema = create.schema ? create.schema->name : create.info->GetQualifiedName().Schema();
		return RLSIsPolicyLogSchema(schema.GetIdentifierName());
	}
	case LogicalOperatorType::LOGICAL_COPY_DATABASE:
		// COPY FROM DATABASE creates every schema and entry of the source, the source's log included.
		for (auto &entry : plan.Cast<LogicalCopyDatabase>().info->entries) {
			if (RLSIsPolicyLogSchema(entry->GetQualifiedName().Schema().GetIdentifierName())) {
				return true;
			}
		}
		return false;
	case LogicalOperatorType::LOGICAL_INVALID:
	case LogicalOperatorType::LOGICAL_PROJECTION:
	case LogicalOperatorType::LOGICAL_FILTER:
	case LogicalOperatorType::LOGICAL_AGGREGATE_AND_GROUP_BY:
	case LogicalOperatorType::LOGICAL_WINDOW:
	case LogicalOperatorType::LOGICAL_UNNEST:
	case LogicalOperatorType::LOGICAL_LIMIT:
	case LogicalOperatorType::LOGICAL_ORDER_BY:
	case LogicalOperatorType::LOGICAL_TOP_N:
	case LogicalOperatorType::LOGICAL_COPY_TO_FILE:
	case LogicalOperatorType::LOGICAL_DISTINCT:
	case LogicalOperatorType::LOGICAL_SAMPLE:
	case LogicalOperatorType::LOGICAL_PIVOT:
	case LogicalOperatorType::LOGICAL_SECURE_VIEW:
	case LogicalOperatorType::LOGICAL_GET:
	case LogicalOperatorType::LOGICAL_CHUNK_GET:
	case LogicalOperatorType::LOGICAL_DELIM_GET:
	case LogicalOperatorType::LOGICAL_EXPRESSION_GET:
	case LogicalOperatorType::LOGICAL_DUMMY_SCAN:
	case LogicalOperatorType::LOGICAL_EMPTY_RESULT:
	case LogicalOperatorType::LOGICAL_CTE_REF:
	case LogicalOperatorType::LOGICAL_JOIN:
	case LogicalOperatorType::LOGICAL_DELIM_JOIN:
	case LogicalOperatorType::LOGICAL_COMPARISON_JOIN:
	case LogicalOperatorType::LOGICAL_ANY_JOIN:
	case LogicalOperatorType::LOGICAL_CROSS_PRODUCT:
	case LogicalOperatorType::LOGICAL_POSITIONAL_JOIN:
	case LogicalOperatorType::LOGICAL_ASOF_JOIN:
	case LogicalOperatorType::LOGICAL_DEPENDENT_JOIN:
	case LogicalOperatorType::LOGICAL_UNION:
	case LogicalOperatorType::LOGICAL_EXCEPT:
	case LogicalOperatorType::LOGICAL_INTERSECT:
	case LogicalOperatorType::LOGICAL_RECURSIVE_CTE:
	case LogicalOperatorType::LOGICAL_MATERIALIZED_CTE:
	case LogicalOperatorType::LOGICAL_INSERT:
	case LogicalOperatorType::LOGICAL_DELETE:
	case LogicalOperatorType::LOGICAL_UPDATE:
	case LogicalOperatorType::LOGICAL_MERGE_INTO:
	case LogicalOperatorType::LOGICAL_TRIGGER:
	case LogicalOperatorType::LOGICAL_ALTER:
	case LogicalOperatorType::LOGICAL_DROP:
	case LogicalOperatorType::LOGICAL_PRAGMA:
	case LogicalOperatorType::LOGICAL_TRANSACTION:
	case LogicalOperatorType::LOGICAL_ATTACH:
	case LogicalOperatorType::LOGICAL_DETACH:
	case LogicalOperatorType::LOGICAL_EXPLAIN:
	case LogicalOperatorType::LOGICAL_PREPARE:
	case LogicalOperatorType::LOGICAL_EXECUTE:
	case LogicalOperatorType::LOGICAL_EXPORT:
	case LogicalOperatorType::LOGICAL_VACUUM:
	case LogicalOperatorType::LOGICAL_SET:
	case LogicalOperatorType::LOGICAL_LOAD:
	case LogicalOperatorType::LOGICAL_RESET:
	case LogicalOperatorType::LOGICAL_UPDATE_EXTENSIONS:
	case LogicalOperatorType::LOGICAL_CONNECT:
	case LogicalOperatorType::LOGICAL_DISCONNECT:
	case LogicalOperatorType::LOGICAL_EXTERNAL_RESOURCE:
	case LogicalOperatorType::LOGICAL_CREATE_SECRET:
	case LogicalOperatorType::LOGICAL_EXTENSION_OPERATOR:
		return false;
	}
	return false;
}
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

static void RefuseCreatingInThePolicyLogSchema(LogicalOperator &plan) {
	if (!CreatesInThePolicyLogSchema(plan)) {
		return;
	}
	throw PermissionException(
	    "'%s' is where row-level security keeps the policies of this database. It is created and "
	    "written by the extension itself, and nothing can be created in it from SQL: a table there under "
	    "the log's name would be read as a damaged log, and anything else under that name would stop "
	    "policies on this database from being written down.",
	    RLS_LOG_SCHEMA);
}

//! Dropping the log is the one way SQL can stop enforcement without saying so: nothing changes in the
//! running instance, because the policies are in memory, and the database comes back unprotected the
//! next time it is opened. drop_policy() and DISABLE ROW LEVEL SECURITY say it out loud and are left
//! alone; this does not, so it is refused. Dropping the schema is the same move by another name.
static void RefuseDroppingThePolicyLog(LogicalDrop &drop) {
	auto &name = drop.info->GetQualifiedName();
	bool is_log = false;
	if (drop.info->type == CatalogType::TABLE_ENTRY) {
		is_log = RLSIsPolicyLog(name.Schema().GetIdentifierName(), name.Name().GetIdentifierName());
	} else if (drop.info->type == CatalogType::SCHEMA_ENTRY) {
		for (auto &component : name.Path()) {
			is_log = is_log || RLSIsPolicyLogSchema(component.GetIdentifierName());
		}
	}
	if (!is_log) {
		return;
	}
	throw PermissionException(
	    "'%s.%s' is where row-level security keeps the policies of this database. Dropping it would leave "
	    "every table in the database unprotected the next time it is opened, without changing anything now. "
	    "Use drop_policy() or ALTER TABLE ... DISABLE ROW LEVEL SECURITY to stop enforcing a policy.",
	    RLS_LOG_SCHEMA, RLS_LOG_TABLE);
}

//! Renaming the log, or taking a column off it, does what dropping it does: the running instance
//! carries on from memory, and the next open finds no log or one it cannot read. Any ALTER naming
//! something in the schema is refused - there is nothing in there for a user to alter.
static void RefuseAlteringThePolicyLog(LogicalAlter &alter) {
	auto &name = alter.info->GetQualifiedName();
	if (!RLSIsPolicyLogSchema(name.Schema().GetIdentifierName())) {
		return;
	}
	throw PermissionException(
	    "'%s' is where row-level security keeps the policies of this database, and is maintained by the "
	    "extension rather than by SQL. Use drop_policy() or ALTER TABLE ... DISABLE ROW LEVEL SECURITY to "
	    "stop enforcing a policy.",
	    RLS_LOG_SCHEMA);
}

static void ApplyRLSToQueryPlan(PlannerExtensionInput &input, unique_ptr<LogicalOperator> &plan,
                                RLSPlanState &rls_state);

//! Every subquery in an expression, at any depth. A subquery's own operands - the left side of IN,
//! = ANY or > ALL - are children of the subquery expression and can hold subqueries of their own, so
//! the walk goes on below a subquery it has found rather than stopping there, as
//! ExpressionIterator::VisitExpressionMutable would.
static void ApplyRLSToSubqueriesIn(PlannerExtensionInput &input, Expression &expression, RLSPlanState &rls_state) {
	if (expression.GetExpressionClass() == ExpressionClass::BOUND_SUBQUERY) {
		auto &subquery = expression.Cast<BoundSubqueryExpression>();
		auto saved_has_target = rls_state.has_write_target;
		rls_state.has_write_target = false;
		ApplyRLSToQueryPlan(input, subquery.SubqueryMutable().plan, rls_state);
		rls_state.has_write_target = saved_has_target;
	}
	ExpressionIterator::EnumerateChildren(expression,
	                                      [&](Expression &child) { ApplyRLSToSubqueriesIn(input, child, rls_state); });
}

//! The binder plans most subqueries into joins, but leaves some as expressions - in an outer join's
//! condition, for one - until after this pass. Each carries a plan of its own that the descent through
//! children never reaches. None of them is the scan feeding a write, whatever table it reads.
static void ApplyRLSToSubqueries(PlannerExtensionInput &input, LogicalOperator &op, RLSPlanState &rls_state) {
	LogicalOperatorVisitor::EnumerateExpressions(
	    op, [&](unique_ptr<Expression> *expression) { ApplyRLSToSubqueriesIn(input, **expression, rls_state); });
}

static void ApplyRLSToQueryPlan(PlannerExtensionInput &input, unique_ptr<LogicalOperator> &plan,
                                RLSPlanState &rls_state) {
	if (!plan) {
		return;
	}
	ApplyRLSToSubqueries(input, *plan, rls_state);

	auto &transaction_state = rls_state.transaction;
	// Refusing an operator like this is a promise that every other write is checked, which is not a
	// promise this build makes to a connection that may bypass in the first place: such a connection
	// has no WITH CHECK applied to it on any table, so an unchecked write through an unknown operator
	// costs it nothing it did not already have. Failing the query here for that connection would only
	// refuse a statement this build could otherwise run untouched, for a guarantee it was never given.
	if (IsUnhandledWriteOperator(plan->type) && !transaction_state.MayBypass()) {
		throw NotImplementedException(
		    "row-level security cannot be enforced on %s: this statement modifies rows through a path this "
		    "extension does not know how to check. Disable row-level security on the tables involved to run it.",
		    EnumUtil::ToString(plan->type));
	}
	if (plan->type == LogicalOperatorType::LOGICAL_MERGE_INTO) {
		RefuseMergeIntoProtectedTable(input, transaction_state, plan->Cast<LogicalMergeInto>());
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
			    transaction_state.TryGetEnabledState(input.context, *table, state)) {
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

//! Registers every table the plan writes to, trigger bodies included, as written by this transaction;
//! see RLSPolicyStore::RegisterWrite. Before the enforcement pass reads any of their states: from
//! here until this transaction ends, no other one can change them.
static void RegisterWrites(ClientContext &context, RLSTransactionState &transaction, LogicalOperator &plan) {
	switch (plan.type) {
	case LogicalOperatorType::LOGICAL_INSERT:
		transaction.RegisterWrite(context, plan.Cast<LogicalInsert>().table);
		break;
	case LogicalOperatorType::LOGICAL_UPDATE:
		transaction.RegisterWrite(context, plan.Cast<LogicalUpdate>().table);
		break;
	case LogicalOperatorType::LOGICAL_DELETE:
		transaction.RegisterWrite(context, plan.Cast<LogicalDelete>().table);
		break;
	case LogicalOperatorType::LOGICAL_MERGE_INTO:
		transaction.RegisterWrite(context, plan.Cast<LogicalMergeInto>().table);
		break;
	default:
		break;
	}
	for (auto &child : plan.children) {
		RegisterWrites(context, transaction, *child);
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

//! EXPLAIN ANALYZE runs the statement it explains, so the refusals below look through it.
static unique_ptr<LogicalOperator> &ExplainedStatement(unique_ptr<LogicalOperator> &plan) {
	if (plan->type == LogicalOperatorType::LOGICAL_EXPLAIN && !plan->children.empty()) {
		return ExplainedStatement(plan->children[0]);
	}
	return plan;
}

//! Runs on every statement right after it is bound, through Planner::CreatePlan, so before the
//! optimizer and whatever the optimizer settings say.
static void RLSPostBindEntryPoint(PlannerExtensionInput &input, BoundStatement &statement) {
	auto &transaction_state = RLSTransactionState::Get(input.context);
	// Belt and braces alongside registering state on every connection open at load time: a connection
	// that reached planning with no RLS state yet registered would otherwise never have had QueryBegin
	// called on it at all, and would plan its first statement against an empty in-memory store no
	// matter what the policy log on disk says.
	//
	// Before MarkEnforcementRan, not after: QueryBegin resets the mark, so calling it afterwards would
	// make OnFinalizePrepare refuse a query whose enforcement plainly did run.
	transaction_state.EnsureQueryBegun(input.context);
	// Ahead of every early return below: what OnFinalizePrepare needs to know is whether this pass
	// was reached at all, not whether it found anything to do.
	transaction_state.MarkEnforcementRan();

	auto &plan = statement.plan;
	if (!plan) {
		return;
	}
	auto &root_slot = ExplainedStatement(plan);
	auto &root = *root_slot;
	// PREPARE, and an EXECUTE that re-plans, hold a body planned by a Planner of their own
	// (bind_prepare.cpp, bind_execute.cpp), which ran this pass on it already. Walking it again would
	// apply every policy twice.
	if (root.type == LogicalOperatorType::LOGICAL_PREPARE || root.type == LogicalOperatorType::LOGICAL_EXECUTE) {
		return;
	}
	// Unconditional, and ahead of anywhere bypass is answered further down this pass, because this is
	// not enforcement: a connection allowed to read and write protected tables unfiltered is still
	// not allowed to put anything where the extension keeps its own state. A DDL statement is the
	// root of its plan, so there is nothing to descend into.
	RefuseCreatingInThePolicyLogSchema(root);
	switch (root.type) {
	case LogicalOperatorType::LOGICAL_DROP:
		RefuseDroppingThePolicyLog(root.Cast<LogicalDrop>());
		break;
	case LogicalOperatorType::LOGICAL_ALTER:
		RefuseAlteringThePolicyLog(root.Cast<LogicalAlter>());
		break;
	default:
		break;
	}
	// Also for every connection: what is protected here is the policies, which are kept by name and
	// read by name, not access to rows.
	RLSRefuseBreakingPolicyDependencies(input.context, transaction_state, root);
	if (root.type == LogicalOperatorType::LOGICAL_ALTER && RLSIsPolicyFollowedRename(*root.Cast<LogicalAlter>().info) &&
	    !transaction_state.List(input.context).empty()) {
		// Which policies the rename carries across is worked out when it runs, from the state then:
		// planned now, a PREPARE or an EXPLAIN would rename nothing.
		root_slot = RLSPlanPolicyFollowedRename(input, std::move(root.Cast<LogicalAlter>().info));
		return;
	}
	if (root.type == LogicalOperatorType::LOGICAL_DROP && RLSIsPolicyReleasingDrop(*root.Cast<LogicalDrop>().info) &&
	    !transaction_state.List(input.context).empty()) {
		// The same for what a drop releases.
		root_slot = RLSPlanPolicyReleasingDrop(input, std::move(root.Cast<LogicalDrop>().info));
		return;
	}
	if (IsMaintenancePlan(root)) {
		return;
	}
	// The pass runs in full from here on, bypass or not. Whether this connection may bypass is
	// answered per table, inside TryGetEnabledState - for every table except the log, which is not
	// what bypass is about and which TryGetEnabledState reports as enabled before it ever reaches the
	// bypass question. A bypassing connection's plan therefore comes back unchanged for every
	// ordinary table, exactly as for a table nobody ever enabled RLS on.
	//
	// No try/catch here on purpose: swallowing an error would turn a broken policy into an
	// unfiltered table scan.
	RegisterWrites(input.context, transaction_state, *plan);
	// The write checks go first: completing the row an update checks means adding columns to the
	// scan that feeds it, which the read filter is about to wrap behind a projection of its own.
	ApplyRLSWriteChecks(input, transaction_state, plan);
	RLSPlanState rls_state(transaction_state);
	ApplyRLSToQueryPlan(input, plan, rls_state);
}

RLSPlannerExtension::RLSPlannerExtension() {
	post_bind_function = RLSPostBindEntryPoint;
}

} // namespace duckdb
