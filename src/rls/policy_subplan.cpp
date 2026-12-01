#include "rls/policy_subplan.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/parser/keyword_helper.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/planner/binder.hpp"
#include "duckdb/planner/expression/bound_columnref_expression.hpp"
#include "duckdb/planner/operator/logical_projection.hpp"
#include "duckdb/planner/operator/logical_secure_view.hpp"
#include "rls/policy_predicate.hpp"
#include "rls/policy_qualify.hpp"

namespace duckdb {

//! Renders the policy predicate as SQL text, following the same shape as the expression path:
//! permissive policies OR-ed, restrictive ones AND-ed on top, and a constant FALSE when nothing
//! grants access to the command.
static string RenderCommandPredicate(const RLSTableState &state, RLSCommand command) {
	return CombineRLSSQL(state, command, [&](const RLSPolicy &policy) { return "(" + policy.using_expr + ")"; });
}

//! Each command's policies are combined on their own and the results AND-ed, matching the
//! expression path: a permissive UPDATE policy must not widen what the SELECT policies allow.
static string RenderPredicate(const RLSTableState &state, const vector<RLSCommand> &commands) {
	string predicate;
	for (auto command : commands) {
		if (!predicate.empty()) {
			predicate += " AND ";
		}
		predicate += "(" + RenderCommandPredicate(state, command) + ")";
	}
	return predicate;
}

//! The scan's projected columns, named so the binder reproduces them in the same order.
static string RenderSelectList(LogicalGet &get) {
	string select_list;
	for (auto &column_id : get.GetColumnIds()) {
		if (!select_list.empty()) {
			select_list += ", ";
		}
		auto index = column_id.GetPrimaryIndex();
		if (index == COLUMN_IDENTIFIER_ROW_ID) {
			// A column of the table named rowid takes the name over, and there is no other way to say
			// the row id in SQL: the sub-plan would hand the write that column's values as row ids,
			// and the write would land on whichever rows they happen to number.
			for (auto &name : get.names) {
				if (StringUtil::CIEquals(name.GetIdentifierName(), "rowid")) {
					throw NotImplementedException(
					    "RLS cannot apply a policy containing a subquery to this write: the table has a column "
					    "named \"rowid\", which hides the row id the write needs. Rename the column.");
				}
			}
			select_list += "rowid";
		} else if (index < get.names.size()) {
			select_list += KeywordHelper::WriteOptionallyQuoted(get.names[index].GetIdentifierName());
		} else {
			// A virtual column with no name to select. Refusing beats emitting a scan whose
			// columns do not line up with what the rest of the plan expects.
			throw NotImplementedException(
			    "RLS cannot apply a policy containing a subquery to this scan: it reads a virtual "
			    "column that cannot be named");
		}
	}
	// A scan that projects nothing at all, as in count(*). The value is never read; it only gives
	// the sub-select a column list.
	return select_list.empty() ? "NULL" : select_list;
}

string RLSQualifiedTableName(TableCatalogEntry &table) {
	return KeywordHelper::WriteOptionallyQuoted(table.ParentCatalog().GetName().GetIdentifierName()) + "." +
	       KeywordHelper::WriteOptionallyQuoted(table.ParentSchema().name.GetIdentifierName()) + "." +
	       KeywordHelper::WriteOptionallyQuoted(table.name.GetIdentifierName());
}

void ReplaceScanWithPolicySubplan(PlannerExtensionInput &input, unique_ptr<LogicalOperator> &plan, LogicalGet &get,
                                  const RLSTableState &state, const vector<RLSCommand> &commands,
                                  TableCatalogEntry &table) {
	auto original_table_index = get.table_index;
	// What the rest of the plan reads from the scan: one binding even for a scan projecting nothing,
	// which RenderSelectList gives a column of its own.
	auto output_size = get.GetColumnBindings().size();
	auto sql = "SELECT " + RenderSelectList(get) + " FROM " + RLSQualifiedTableName(table) + " WHERE " +
	           RenderPredicate(state, commands);

	Parser parser(RLSPolicyParserOptions(input.context));
	parser.ParseQuery(sql);
	if (parser.statements.size() != 1) {
		throw InternalException("RLS policy sub-plan did not produce a single statement");
	}

	// A VIEW_BINDER is the right isolation here, and the same thing DuckDB uses for a view body.
	// GetRootBinder crosses binder types, so table indices still come from the outer query's
	// counter and cannot collide; GetActiveBinders stops at a VIEW_BINDER, so the policy cannot
	// correlate to the tables of the query that triggered it.
	auto binder = Binder::CreateBinder(input.context, &input.binder, BinderType::VIEW_BINDER);

	// Binding a statement reports on the root binder, which belongs to the statement being
	// planned. Restore what it says it returns so that, say, an UPDATE keeps reporting changed
	// rows rather than a query result.
	auto &properties = input.binder.GetStatementProperties();
	auto original_return_type = properties.return_type;

	auto bound = binder->Bind(*parser.statements[0]);
	properties.return_type = original_return_type;

	// Correlated subqueries are left as dependent joins: Planner::CreatePlan flattens the whole plan,
	// this sub-plan included, right after this pass.

	auto bindings = bound.plan->GetColumnBindings();
	if (bindings.size() < output_size || bound.types.size() < output_size) {
		throw InternalException("RLS policy sub-plan produced %llu columns, expected %llu", (uint64_t)bindings.size(),
		                        (uint64_t)output_size);
	}

	vector<unique_ptr<Expression>> projection_list;
	for (idx_t i = 0; i < output_size; i++) {
		projection_list.push_back(make_uniq<BoundColumnRefExpression>(bound.types[i], bindings[i]));
	}
	auto projection = make_uniq<LogicalProjection>(original_table_index, std::move(projection_list));
	projection->children.emplace_back(std::move(bound.plan));
	projection->ResolveOperatorTypes();
	projection->EstimateCardinality(input.context);

	plan = RLSSecureBoundary(input.context, table, state, commands, std::move(projection));
}

unique_ptr<LogicalOperator> RLSSecureBoundary(ClientContext &context, TableCatalogEntry &table,
                                              const RLSTableState &state, const vector<RLSCommand> &commands,
                                              unique_ptr<LogicalOperator> plan) {
	auto label = "row-level security on " + table.name.GetIdentifierName();
	for (auto command : commands) {
		label +=
		    "\n" + RLSCommandToString(command) + ": " + CombineRLSSQL(state, command, [&](const RLSPolicy &policy) {
			    // Rendered by the parser, so it already brackets whatever it has to.
			    return RLSDisplayPolicyExpression(context, policy.using_expr);
		    });
	}
	auto boundary = make_uniq<LogicalSecureView>(std::move(label), std::move(plan));
	boundary->ResolveOperatorTypes();
	boundary->EstimateCardinality(context);
	return std::move(boundary);
}

} // namespace duckdb
