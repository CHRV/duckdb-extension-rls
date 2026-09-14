#include "rls/policy_predicate.hpp"

#include "duckdb/planner/expression/bound_conjunction_expression.hpp"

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

} // namespace duckdb
