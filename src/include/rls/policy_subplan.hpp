#pragma once

#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/optimizer/optimizer_extension.hpp"
#include "duckdb/planner/logical_operator.hpp"
#include "duckdb/planner/operator/logical_get.hpp"
#include "rls/policy_store.hpp"

namespace duckdb {

//! The table's catalog.schema.table, quoted where it has to be, for a statement handed back to the
//! parser.
string RLSQualifiedTableName(TableCatalogEntry &table);

//! Replaces a scan of a protected table with the plan DuckDB's own binder produces for
//!
//!     SELECT <the columns the scan projected> FROM <table> WHERE <the policy predicate>
//!
//! This is how a policy containing a subquery is applied. Injecting the bound expression into a
//! filter cannot work for those: the binder is what flattens a subquery into a join, and it has
//! finished long before an optimizer extension runs, so the subquery would never be flattened.
//! Handing the whole predicate back to the binder sidesteps that entirely.
//!
//! The result is wrapped in a projection that republishes the scan's original table index and
//! output width, so the rest of the plan sees no difference.
void ReplaceScanWithPolicySubplan(OptimizerExtensionInput &input, unique_ptr<LogicalOperator> &plan, LogicalGet &get,
                                  const RLSTableState &state, const vector<RLSCommand> &commands,
                                  TableCatalogEntry &table);

} // namespace duckdb
