#include "rls/check_subplan.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/optimizer/optimizer.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/planner/binder.hpp"
#include "duckdb/planner/expression/bound_cast_expression.hpp"
#include "duckdb/planner/expression/bound_columnref_expression.hpp"
#include "duckdb/planner/expression_iterator.hpp"
#include "duckdb/planner/operator/logical_filter.hpp"
#include "duckdb/planner/operator/logical_get.hpp"
#include "duckdb/planner/operator/logical_projection.hpp"
#include "duckdb/planner/operator/logical_update.hpp"
#include "duckdb/planner/subquery/flatten_dependent_join.hpp"
#include "rls/policy_functions.hpp"
#include "rls/policy_subplan.hpp"

namespace duckdb {

bool CheckNeedsSubplan(const RLSTableState &state, RLSCommand command) {
	for (auto &policy : state.policies) {
		if (!policy.AppliesTo(command)) {
			continue;
		}
		if (policy.check_expr.empty() ? policy.has_subquery : policy.check_has_subquery) {
			return true;
		}
	}
	return false;
}

//! Renders what the row being written has to satisfy, in the same shape as everywhere else:
//! permissive checks OR-ed, restrictive ones AND-ed on top, and a constant FALSE when no permissive
//! policy applies to the command. A policy with no WITH CHECK falls back to its USING expression,
//! as in PostgreSQL, so that a policy cannot write rows it would then hide.
static string RenderCheckPredicate(const RLSTableState &state, RLSCommand command) {
	string permissive;
	string restrictive;
	bool has_permissive = false;

	for (auto &policy : state.policies) {
		if (!policy.AppliesTo(command)) {
			continue;
		}
		auto &expression = policy.check_expr.empty() ? policy.using_expr : policy.check_expr;
		auto &target = policy.permissive ? permissive : restrictive;
		if (!target.empty()) {
			target += policy.permissive ? " OR " : " AND ";
		}
		target += "(" + expression + ")";
		has_permissive = has_permissive || policy.permissive;
	}

	auto predicate = has_permissive ? "(" + permissive + ")" : string("false");
	if (!restrictive.empty()) {
		predicate += " AND (" + restrictive + ")";
	}
	return predicate;
}

//! The slot holding the scan of the table the check was bound against, so it can be swapped out.
static optional_ptr<unique_ptr<LogicalOperator>> FindScanSlot(unique_ptr<LogicalOperator> &op,
                                                              const TableCatalogEntry &table) {
	if (op->type == LogicalOperatorType::LOGICAL_GET && op->Cast<LogicalGet>().GetTable().get() == &table) {
		return &op;
	}
	for (auto &child : op->children) {
		auto found = FindScanSlot(child, table);
		if (found) {
			return found;
		}
	}
	return nullptr;
}

//! Points whatever the write reads from its old source at the columns republished for it.
static void RemapToRepublished(Expression &expr, const vector<ColumnBinding> &source_bindings, idx_t republished) {
	if (expr.type == ExpressionType::BOUND_COLUMN_REF) {
		auto &binding = expr.Cast<BoundColumnRefExpression>().binding;
		for (idx_t i = 0; i < source_bindings.size(); i++) {
			if (binding == source_bindings[i]) {
				binding = ColumnBinding(republished, i);
				break;
			}
		}
		return;
	}
	ExpressionIterator::EnumerateChildren(
	    expr, [&](Expression &child) { RemapToRepublished(child, source_bindings, republished); });
}

void GuardWriteSourceWithCheckSubplan(OptimizerExtensionInput &input, LogicalOperator &write,
                                      TableCatalogEntry &table, const RLSTableState &state, RLSCommand command,
                                      const vector<unique_ptr<Expression>> &new_row) {
	auto sql = "SELECT (" + RenderCheckPredicate(state, command) + ") FROM " + RLSQualifiedTableName(table);

	Parser parser(input.context.GetParserOptions());
	parser.ParseQuery(sql);
	if (parser.statements.size() != 1) {
		throw InternalException("RLS check sub-plan did not produce a single statement");
	}

	// Bound in isolation from the statement being optimized, for the same reasons the read path
	// does it: the policy may not correlate to the caller's tables, and table indices still have to
	// come from the outer query's counter so they cannot collide.
	auto binder = Binder::CreateBinder(input.context, &input.optimizer.binder, BinderType::VIEW_BINDER);
	auto &properties = input.optimizer.binder.GetStatementProperties();
	auto original_return_type = properties.return_type;
	auto bound = binder->Bind(*parser.statements[0]);
	properties.return_type = original_return_type;
	bound.plan = FlattenDependentJoins::DecorrelateIndependent(*binder, std::move(bound.plan));

	if (bound.plan->type != LogicalOperatorType::LOGICAL_PROJECTION || bound.plan->children.size() != 1 ||
	    bound.plan->expressions.size() != 1) {
		throw InternalException("RLS check sub-plan for table '%s' does not have the expected shape", table.name);
	}
	auto check_expression = std::move(bound.plan->expressions[0]);
	if (check_expression->return_type.id() != LogicalTypeId::BOOLEAN) {
		check_expression =
		    BoundCastExpression::AddCastToType(input.context, std::move(check_expression), LogicalType::BOOLEAN);
	}
	auto body = std::move(bound.plan->children[0]);

	auto slot = FindScanSlot(body, table);
	if (!slot) {
		throw InternalException("RLS check sub-plan for table '%s' lost its scan", table.name);
	}
	auto &get = (*slot)->Cast<LogicalGet>();
	auto stand_in_index = get.table_index;

	auto source = std::move(write.children[0]);
	source->ResolveOperatorTypes();
	auto source_bindings = source->GetColumnBindings();
	auto source_types = source->types;

	// The row being written stands in for the table: every column the check reads takes the value
	// the row will hold, in the order the scan projected them. The write's own input rides along
	// behind those, so the joins the subquery introduced cannot lose it.
	vector<unique_ptr<Expression>> stand_in_list;
	for (auto &column_id : get.GetColumnIds()) {
		auto column_index = column_id.GetPrimaryIndex();
		if (column_index >= new_row.size() || !new_row[column_index]) {
			throw NotImplementedException(
			    "RLS policy on table '%s' checks column '%s', which this statement does not provide a new value "
			    "for. Include the column in the statement, or scope the policy to the commands it can be checked "
			    "for.",
			    table.name, column_index < get.names.size() ? get.names[column_index] : "?");
		}
		stand_in_list.push_back(new_row[column_index]->Copy());
	}
	auto new_row_width = stand_in_list.size();
	for (idx_t i = 0; i < source_bindings.size(); i++) {
		stand_in_list.push_back(make_uniq<BoundColumnRefExpression>(source_types[i], source_bindings[i]));
	}

	auto stand_in = make_uniq<LogicalProjection>(stand_in_index, std::move(stand_in_list));
	stand_in->children.push_back(std::move(source));
	stand_in->ResolveOperatorTypes();
	stand_in->EstimateCardinality(input.context);
	*slot = std::move(stand_in);

	// The check result, then the write's input again.
	vector<unique_ptr<Expression>> checked_list;
	checked_list.push_back(std::move(check_expression));
	for (idx_t i = 0; i < source_bindings.size(); i++) {
		checked_list.push_back(
		    make_uniq<BoundColumnRefExpression>(source_types[i], ColumnBinding(stand_in_index, new_row_width + i)));
	}
	auto checked_index = input.optimizer.binder.GenerateTableIndex();
	auto checked = make_uniq<LogicalProjection>(checked_index, std::move(checked_list));
	checked->children.push_back(std::move(body));
	checked->ResolveOperatorTypes();
	checked->EstimateCardinality(input.context);

	auto guard = MakeRLSCheckGuard(
	    make_uniq<BoundColumnRefExpression>(LogicalType::BOOLEAN, ColumnBinding(checked_index, 0)), table.name);
	auto filter = make_uniq<LogicalFilter>(std::move(guard));
	filter->children.push_back(std::move(checked));
	filter->ResolveOperatorTypes();
	filter->EstimateCardinality(input.context);

	// Hand the write back exactly the columns it had, in the same order and width.
	auto republished_index = input.optimizer.binder.GenerateTableIndex();
	vector<unique_ptr<Expression>> republished_list;
	for (idx_t i = 0; i < source_bindings.size(); i++) {
		republished_list.push_back(
		    make_uniq<BoundColumnRefExpression>(source_types[i], ColumnBinding(checked_index, 1 + i)));
	}
	auto republished = make_uniq<LogicalProjection>(republished_index, std::move(republished_list));
	republished->children.push_back(std::move(filter));
	republished->ResolveOperatorTypes();
	republished->EstimateCardinality(input.context);
	write.children[0] = std::move(republished);

	// An insert reads its source by position, but an update names the columns it assigns.
	if (write.type == LogicalOperatorType::LOGICAL_UPDATE) {
		for (auto &expression : write.Cast<LogicalUpdate>().expressions) {
			RemapToRepublished(*expression, source_bindings, republished_index);
		}
	}
}

} // namespace duckdb
