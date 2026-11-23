#pragma once

#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/planner/planner_extension.hpp"
#include "duckdb/planner/logical_operator.hpp"
#include "rls/policy_store.hpp"

namespace duckdb {

//! Guards the source of a write with a check predicate that contains a subquery.
//!
//! A subquery cannot be injected as an expression - the binder is what turns one into a join, and
//! by the time this pass runs it has finished with the statement - so the predicate is handed back to
//! the binder as
//!
//!     SELECT (<the check predicate>) FROM <table>
//!
//! and the scan of the table in the resulting plan is then replaced by the rows the write is about
//! to store: a projection publishing that scan's table index, whose columns are the new row's
//! values. The check therefore reads the row being written wherever it would have read the table,
//! while the subquery keeps the shape the binder gave it.
//!
//! The write's own input is carried through the same projection so that nothing is lost under the
//! joins the subquery introduced, and handed back to the write operator unchanged in order and
//! width. `new_row` holds one expression per logical table column, or null where the statement
//! provides no value for it.
void GuardWriteSourceWithCheckSubplan(PlannerExtensionInput &input, LogicalOperator &write,
                                      TableCatalogEntry &table, const RLSTableState &state, RLSCommand command,
                                      const vector<unique_ptr<Expression>> &new_row);

//! Whether any check that applies to this command contains a subquery, and therefore has to go
//! through the sub-plan above rather than through an injected expression.
bool CheckNeedsSubplan(const RLSTableState &state, RLSCommand command);

} // namespace duckdb
