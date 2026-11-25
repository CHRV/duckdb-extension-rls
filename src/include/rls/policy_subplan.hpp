#pragma once

#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/planner/planner_extension.hpp"
#include "duckdb/planner/logical_operator.hpp"
#include "duckdb/planner/operator/logical_get.hpp"
#include "rls/policy_store.hpp"

namespace duckdb {

//! The table's catalog.schema.table, quoted where it has to be, for a statement handed back to the
//! parser.
string RLSQualifiedTableName(TableCatalogEntry &table);

//! Puts what replaces a protected table's scan behind DuckDB's secure-view boundary, the
//! counterpart of a PostgreSQL security_barrier view: the optimizer may still push a query's filter
//! into it, but one that can throw or has side effects is evaluated only after the policy has
//! filtered, so an error cannot report a value from a row the policy hides. The boundary also
//! freezes the cardinality estimate, so the plan around it does not depend on what statistics say
//! about the hidden rows.
//!
//! EXPLAIN never shows the operators inside a secure view, so the boundary's own label says what it
//! enforces: the predicate of each command, as rls_policies() shows the policies it combines. That
//! is the policies' text, which any connection can read, and nothing about the rows.
unique_ptr<LogicalOperator> RLSSecureBoundary(ClientContext &context, TableCatalogEntry &table,
                                              const RLSTableState &state, const vector<RLSCommand> &commands,
                                              unique_ptr<LogicalOperator> plan);

//! Replaces a scan of a protected table with the plan DuckDB's own binder produces for
//!
//!     SELECT <the columns the scan projected> FROM <table> WHERE <the policy predicate>
//!
//! This is how a policy containing a subquery is applied. Injecting the bound expression into a
//! filter cannot work for those: the binder is what plans a subquery into a join, and by the time
//! this pass runs it has finished with the statement. Handing the whole predicate back to the binder
//! sidesteps that entirely.
//!
//! The result is wrapped in a projection that republishes the scan's original table index and
//! output width, so the rest of the plan sees no difference.
void ReplaceScanWithPolicySubplan(PlannerExtensionInput &input, unique_ptr<LogicalOperator> &plan, LogicalGet &get,
                                  const RLSTableState &state, const vector<RLSCommand> &commands,
                                  TableCatalogEntry &table);

} // namespace duckdb
