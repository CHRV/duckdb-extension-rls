#pragma once

#include "duckdb/planner/planner_extension.hpp"
#include "duckdb/planner/operator/logical_get.hpp"

namespace duckdb {

//! Makes sure the scan projects the given column, and returns its position in the scan's output.
//! Both halves of the enforcement need this: the read filter to reach a column the query does not
//! select, and the write check to reach the old value of a column the statement does not assign.
//! The index is a logical column index, which is what a table scan identifies its columns by - see
//! Binder::Bind(BaseTableRef) building the scan's names from ColumnList::Logical().
idx_t EnsureScanProjectsColumn(LogicalGet &get, idx_t column_index);

//! Whether this scan is the one feeding a write operator, which it identifies its rows by the row
//! id of. A second reference to the same table - inside a subquery of the WHERE, say - carries no
//! row id and is a read like any other.
bool ScanFeedsWrite(const LogicalGet &get);

//! Applies row-level security to every statement right after it is bound, before the optimizer runs.
class RLSPlannerExtension : public PlannerExtension {
public:
	RLSPlannerExtension();
};

} // namespace duckdb
