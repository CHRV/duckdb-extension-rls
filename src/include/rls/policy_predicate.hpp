#pragma once

#include "duckdb/planner/expression.hpp"
#include "rls/policy_store.hpp"

namespace duckdb {

//! Joins two bound predicates under a conjunction, treating a null one as "nothing to say".
unique_ptr<Expression> RLSCombineWith(unique_ptr<Expression> left, unique_ptr<Expression> right,
                                      ExpressionType conjunction);
//! The bound predicate no row passes: a constant FALSE.
unique_ptr<Expression> RLSDenyExpression();

//! The same two for the SQL text the sub-plan path renders: `(left AND right)` or `(left OR right)`,
//! and `false`.
string RLSCombineSQL(string left, const string &right, ExpressionType conjunction);
string RLSDenySQL();

//! The one place the combination rule lives: of the policies that apply to this command, the
//! permissive ones are OR-ed, the restrictive ones are AND-ed on top, and when no permissive policy
//! applies at all the answer is `deny` - enabling row-level security without granting anything hides
//! every row rather than letting them all through. Four callers fold four different kinds of
//! predicate through it: two building bound expressions, and two rendering SQL text for the sub-plan
//! path a policy containing a subquery takes. They have to agree, because they decide the same
//! question for the same table.
//!
//! `predicate_for` turns one policy into the caller's kind of predicate, and is called in policy
//! order - the expression callers rely on that, since theirs also projects the columns the policy
//! reads onto the scan as a side effect. `combine` joins two of them under CONJUNCTION_AND or
//! CONJUNCTION_OR. `deny` builds what the caller means by "no row passes", and is only called when
//! that is the answer.
template <class T, class PREDICATE_FOR, class COMBINE, class DENY>
T CombineRLSPolicies(const RLSTableState &state, RLSCommand command, PREDICATE_FOR predicate_for, COMBINE combine,
                     DENY deny) {
	T permissive {};
	T restrictive {};
	bool has_permissive = false;
	bool has_restrictive = false;

	for (auto &policy : state.policies) {
		if (!policy.AppliesTo(command)) {
			continue;
		}
		T predicate = predicate_for(policy);
		if (policy.permissive) {
			permissive = has_permissive ? combine(std::move(permissive), std::move(predicate),
			                                      ExpressionType::CONJUNCTION_OR)
			                            : std::move(predicate);
			has_permissive = true;
		} else {
			restrictive = has_restrictive ? combine(std::move(restrictive), std::move(predicate),
			                                        ExpressionType::CONJUNCTION_AND)
			                              : std::move(predicate);
			has_restrictive = true;
		}
	}

	if (!has_permissive) {
		return deny();
	}
	if (!has_restrictive) {
		return std::move(permissive);
	}
	return combine(std::move(permissive), std::move(restrictive), ExpressionType::CONJUNCTION_AND);
}

//! CombineRLSPolicies for the callers building bound expressions.
template <class PREDICATE_FOR>
unique_ptr<Expression> CombineRLSExpressions(const RLSTableState &state, RLSCommand command,
                                             PREDICATE_FOR predicate_for) {
	return CombineRLSPolicies<unique_ptr<Expression>>(state, command, predicate_for, RLSCombineWith,
	                                                  RLSDenyExpression);
}

//! CombineRLSPolicies for the callers rendering SQL text.
template <class PREDICATE_FOR>
string CombineRLSSQL(const RLSTableState &state, RLSCommand command, PREDICATE_FOR predicate_for) {
	return CombineRLSPolicies<string>(state, command, predicate_for, RLSCombineSQL, RLSDenySQL);
}

} // namespace duckdb
