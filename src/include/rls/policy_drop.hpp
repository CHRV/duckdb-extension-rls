//===----------------------------------------------------------------------===//
//                         RLS Extension
//
// rls/policy_drop.hpp
//
// In PostgreSQL a policy depends on its table, and dropping the table drops its policies with it.
// Here policies are kept by name, so they would otherwise stay filed under the name of a table that
// is gone, and a table created there later - by CREATE TABLE ... AS SELECT, whose rows no WITH CHECK
// sees - would come out protected by them, holding rows they never checked. So dropping a table, or
// the schema it is in, releases the row-level security state the table had.
//
// That has to happen when the DROP runs, not when it is planned: an EXPLAIN, or a PREPARE never
// executed, plans a drop that never happens. So the DROP's plan is replaced by a table function
// that performs the DROP itself and then releases the policies, in the same transaction, with the
// operations the log already knows - drop_policy() and disable_rls() - so that a build that predates
// this reads the result.
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb.hpp"

namespace duckdb {

struct DropInfo;
class LogicalOperator;
struct PlannerExtensionInput;

//! Whether the statement drops something a table's row-level security state goes with: a table, or
//! a schema.
bool RLSIsPolicyReleasingDrop(const DropInfo &info);

//! The plan that performs the drop and then releases the policies of what it dropped.
unique_ptr<LogicalOperator> RLSPlanPolicyReleasingDrop(PlannerExtensionInput &input, unique_ptr<DropInfo> info);

} // namespace duckdb
