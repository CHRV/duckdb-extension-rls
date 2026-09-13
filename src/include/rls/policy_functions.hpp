#pragma once

#include "duckdb/function/table_function.hpp"
#include "duckdb/main/database.hpp"

namespace duckdb {
class ExtensionLoader;
}
#include "duckdb/planner/expression.hpp"

namespace duckdb {

//! Name of the session setting holding the current RLS identity, readable from a policy through
//! rls_current_user(). It is the fallback source: a connection with an identity bound through
//! RLSBindPrincipal ignores it, and so does a sealed database; both refuse SET rls_user rather than
//! pretending to honour it.
extern const char *const RLS_USER_SETTING;

//! Name of the setting that closes the seal. Writable only from false to true; see RLSSeal.
extern const char *const RLS_SEALED_SETTING;

//! Builds the guard expression wrapped around the source of a write: it returns true for every
//! row, or throws when `predicate` is not true, which is how a WITH CHECK violation is reported.
unique_ptr<Expression> MakeRLSCheckGuard(unique_ptr<Expression> predicate, const string &table_name);

//! Table functions behind the statement syntax. They take their arguments positionally because an
//! extension statement binds its function directly with a parameter list, and are therefore not
//! registered in the catalog.
TableFunction GetRLSCreatePolicyStatementFunction();
TableFunction GetRLSSetEnabledStatementFunction();

//! Registers the policy management functions (enable_rls, disable_rls, create_policy, drop_policy),
//! the introspection functions (rls_tables, rls_policies) and rls_current_user().
void RegisterRLSFunctions(ExtensionLoader &loader);

} // namespace duckdb
