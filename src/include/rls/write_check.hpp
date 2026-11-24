#pragma once

#include "duckdb/planner/planner_extension.hpp"
#include "duckdb/planner/logical_operator.hpp"

namespace duckdb {

class RLSTransactionState;

//! Wraps the source of every INSERT and UPDATE into an RLS-protected table in a guard that rejects
//! rows the table's policies would not allow, which is what WITH CHECK means in PostgreSQL.
void ApplyRLSWriteChecks(PlannerExtensionInput &input, RLSTransactionState &transaction,
                         unique_ptr<LogicalOperator> &plan);

} // namespace duckdb
