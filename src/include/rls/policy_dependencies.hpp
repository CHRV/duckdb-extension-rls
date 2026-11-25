//===----------------------------------------------------------------------===//
//                         RLS Extension
//
// rls/policy_dependencies.hpp
//
// What PostgreSQL records in pg_depend for a policy, worked out when a statement could break it:
// the policy depends on the columns of its table that it reads, and on every table, view, function,
// macro and type it names. A statement that would change what one of those means is refused,
// naming the policy, the way DuckDB refuses to drop a column a CHECK constraint reads.
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb.hpp"

namespace duckdb {

class ClientContext;
class LogicalOperator;
class RLSTransactionState;

//! Refuses a DROP, ALTER or CREATE OR REPLACE that would change what a policy reads, or leave a
//! table's protection behind under its old name. For every connection, bypassing or not: what this
//! protects is the policies themselves, which are kept by name.
void RLSRefuseBreakingPolicyDependencies(ClientContext &context, RLSTransactionState &state, LogicalOperator &plan);

} // namespace duckdb
