#pragma once

#include "duckdb/main/database.hpp"

namespace duckdb {

//! Name of the session setting holding the current RLS identity, readable from a policy through
//! rls_current_user().
extern const char *const RLS_USER_SETTING;

//! Registers the policy management functions (enable_rls, disable_rls, create_policy, drop_policy),
//! the introspection functions (rls_tables, rls_policies) and rls_current_user().
void RegisterRLSFunctions(DatabaseInstance &instance);

} // namespace duckdb
