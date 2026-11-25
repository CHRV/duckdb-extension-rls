//===----------------------------------------------------------------------===//
//                         RLS Extension
//
// rls/policy_rename.hpp
//
// PostgreSQL lets a protected table, a table a policy reads and the columns of either be renamed:
// a policy is bound to oids and column numbers, which a rename does not touch. Here policies are
// kept by name, so a rename has to carry them across: the policies of a renamed table are filed
// under its new name, and every policy naming a renamed table, view or column is rewritten.
//
// That has to happen when the ALTER runs, not when it is planned: an EXPLAIN, or a PREPARE never
// executed, plans a rename that never happens. So the ALTER's plan is replaced by a table function
// that performs the ALTER itself and then re-files the policies, in the same transaction, using
// the operations the log already knows - so a build that predates renames reads the result.
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb.hpp"

namespace duckdb {

struct AlterInfo;
class LogicalOperator;
struct PlannerExtensionInput;

//! Whether the statement is a rename the policies have to follow: a table, a view, or a column.
bool RLSIsPolicyFollowedRename(const AlterInfo &info);

//! The plan that performs the rename and then carries the policies across.
unique_ptr<LogicalOperator> RLSPlanPolicyFollowedRename(PlannerExtensionInput &input, unique_ptr<AlterInfo> info);

} // namespace duckdb
