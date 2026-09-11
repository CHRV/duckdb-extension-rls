#pragma once

#include "duckdb/main/database.hpp"
#include "duckdb/planner/expression.hpp"

namespace duckdb {

//! Name of the session setting holding the current RLS identity, readable from a policy through
//! rls_current_user().
extern const char *const RLS_USER_SETTING;

//! Builds the guard expression wrapped around the source of a write: it returns true for every
//! row, or throws when `predicate` is not true, which is how a WITH CHECK violation is reported.
unique_ptr<Expression> MakeRLSCheckGuard(unique_ptr<Expression> predicate, const string &table_name);

//! Registers the policy management functions (enable_rls, disable_rls, create_policy, drop_policy),
//! the introspection functions (rls_tables, rls_policies) and rls_current_user().
void RegisterRLSFunctions(DatabaseInstance &instance);

} // namespace duckdb
