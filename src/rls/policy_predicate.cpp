#include "rls/policy_predicate.hpp"

#include "duckdb/planner/expression/bound_conjunction_expression.hpp"
#include "duckdb/planner/expression/bound_constant_expression.hpp"

namespace duckdb {

unique_ptr<Expression> RLSCombineWith(unique_ptr<Expression> left, unique_ptr<Expression> right,
                                      ExpressionType conjunction) {
	if (!left) {
		return right;
	}
	if (!right) {
		return left;
	}
	return make_uniq<BoundConjunctionExpression>(conjunction, std::move(left), std::move(right));
}

unique_ptr<Expression> RLSDenyExpression() {
	return make_uniq<BoundConstantExpression>(Value::BOOLEAN(false));
}

string RLSCombineSQL(string left, const string &right, ExpressionType conjunction) {
	left.insert(0, 1, '(');
	left += conjunction == ExpressionType::CONJUNCTION_AND ? " AND " : " OR ";
	left += right;
	left += ')';
	return left;
}

string RLSDenySQL() {
	return "false";
}

} // namespace duckdb
