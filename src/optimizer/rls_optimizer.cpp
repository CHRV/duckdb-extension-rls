#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/common/enums/optimizer_type.hpp"
#include "duckdb/execution/expression_executor.hpp"
#include "duckdb/logging/logger.hpp"
#include "duckdb/main/relation/table_relation.hpp"
#include "duckdb/optimizer/optimizer.hpp"
#include "duckdb/parser/expression/bound_expression.hpp"
#include "duckdb/parser/expression/columnref_expression.hpp"
#include "duckdb/parser/expression/comparison_expression.hpp"
#include "duckdb/parser/expression/constant_expression.hpp"
#include "duckdb/parser/parsed_data/create_info.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/planner/binder.hpp"
#include "duckdb/planner/expression/bound_comparison_expression.hpp"
#include "duckdb/planner/expression/bound_conjunction_expression.hpp"
#include "duckdb/planner/expression/bound_constant_expression.hpp"
#include "duckdb/planner/logical_operator.hpp"
#include "duckdb/planner/operator/logical_filter.hpp"
#include "duckdb/planner/operator/logical_get.hpp"
#include "duckdb/planner/operator/logical_limit.hpp"
#include "duckdb/planner/operator/logical_projection.hpp"
#include "optimizer/policy_loader.hpp"
#include "duckdb/planner/expression/bound_columnref_expression.hpp"
#include "duckdb/planner/expression_iterator.hpp"
#include "optimizer/rls_optimizer.hpp"
#include <iostream>
#include "duckdb/common/string_util.hpp"

namespace duckdb {

// Debug flag - can be enabled for troubleshooting
static bool RLS_DEBUG_ENABLED = false;  // Set to true to see query plan structure

#define RLS_DEBUG_LOG(depth, msg) \
	if (RLS_DEBUG_ENABLED) { \
		std::string indent(depth * 2, ' '); \
		std::cerr << indent << "[RLS DEBUG] " << msg << std::endl; \
	}

// Creates RLS filter condition for a table scan operation
static unique_ptr<Expression> CreateRLSFilterCondition(OptimizerExtensionInput &input, LogicalGet &get) {
	auto table = get.GetTable().get();
	if (!table) {
		return nullptr;
	}

	// Extract schema and table name
	string schema_name = table->schema.name;
	string table_name = table->name;

	// Skip RLS schema tables to avoid recursive calls
	if (schema_name == "rls") {
		return nullptr;
	}

	// Load RLS policies for this table
	vector<RLSPolicy> policies;
	try {
		if (PolicyLoader::IsRLSEnabled(input.context, schema_name, table_name)) {
			policies = PolicyLoader::LoadPoliciesForTable(input.context, schema_name, table_name);
		}
	} catch (const Exception &e) {
		// Handle PolicyLoader exceptions gracefully - no policies will be applied
		return nullptr;
	}

	// If no policies to apply, return null
	if (policies.empty()) {
		return nullptr;
	}

	// Create a localized binder for RLS policy binding
	auto localized_binder = Binder::CreateBinder(input.context);
	vector<ColumnIndex> bound_column_ids;
	localized_binder->bind_context.AddBaseTable(0, table_name, get.names, get.returned_types, bound_column_ids, table_name);
	ExpressionBinder expr_binder(*localized_binder, input.context);

	// Process policies and combine according to RLS semantics
	// All policies are currently treated as permissive (combined with OR)
	unique_ptr<Expression> combined_condition;

	for (const auto &policy : policies) {
		try {
			RLS_DEBUG_LOG(0, "Parsing policy: " << policy.condition << " for table " << table_name);
			// Parse policy condition
			auto expression_list = Parser::ParseExpressionList(policy.condition, input.context.GetParserOptions());
			if (expression_list.size() != 1) {
				continue; // Skip malformed policy
			}

			// Bind expression in localized table context
			auto bound_expr = expr_binder.Bind(expression_list[0]);
			if (!bound_expr) {
				continue; // Skip if binding failed
			}

			if (RLS_DEBUG_ENABLED) {
				if (bound_expr->type == ExpressionType::BOUND_COLUMN_REF) {
					auto &col_ref = (BoundColumnRefExpression &)*bound_expr;
					RLS_DEBUG_LOG(0, "Policy column " << col_ref.alias << " bound to local index: " << col_ref.binding.column_index 
					                << " (table index: " << col_ref.binding.table_index << ")");
				}
			}

			// All column refs in the policy bound to table_index 0 (our local index)
			// should be remapped to the actual table index of the LogicalGet later.
			// But since CreateRLSFilterCondition returns the expression, we'll do it in ApplyRLSToQueryPlan.
			
			// Combine with existing conditions using OR logic
			if (!combined_condition) {
				combined_condition = std::move(bound_expr);
			} else {
				combined_condition = make_uniq<BoundConjunctionExpression>(
				    ExpressionType::CONJUNCTION_OR, std::move(combined_condition), std::move(bound_expr));
			}
		} catch (const Exception &e) {
			RLS_DEBUG_LOG(0, "Error binding policy: " << e.what());
			// Skip malformed policy and continue
			continue;
		}
	}

	return combined_condition;
}

// Helper to remap column bindings in an expression to match a target table index
static void RemapColumnBindings(Expression &expr, idx_t target_table_index, int depth = 0) {
	if (expr.type == ExpressionType::BOUND_COLUMN_REF) {
		auto &col_ref = (BoundColumnRefExpression &)expr;
		RLS_DEBUG_LOG(depth, "Remapping column binding from table " << col_ref.binding.table_index
		              << " to " << target_table_index);
		col_ref.binding.table_index = target_table_index;
	}

	// Recursively remap children
	ExpressionIterator::EnumerateChildren(expr, [&](Expression &child) {
		RemapColumnBindings(child, target_table_index, depth);
	});
}

// Helper to ensure all columns in expression are available in the LogicalGet, and remap their column index
// to match the indices in the LogicalGet's column_ids projection.
static void RemapAndAddColumns(Expression &expr, LogicalGet &get, int depth = 0) {
	if (expr.type == ExpressionType::BOUND_COLUMN_REF) {
		auto &col_ref = (BoundColumnRefExpression &)expr;
		RLS_DEBUG_LOG(depth, "RemapAndAddColumns: checking column " << col_ref.binding.column_index
		              << " from table " << col_ref.binding.table_index);
		// Check if this column reference is for our table
		for (auto &table_index : get.GetTableIndex()) {
			if (col_ref.binding.table_index == table_index) {
				RLS_DEBUG_LOG(depth, "  RemapAndAddColumns: found column " << col_ref.alias);
				
				// 1. Find the PHYSICAL index of this column in the table's names list
				idx_t physical_index = DConstants::INVALID_INDEX;
				if (StringUtil::CIEquals(col_ref.alias, "rowid")) {
					physical_index = COLUMN_IDENTIFIER_ROW_ID;
				} else {
					for (idx_t i = 0; i < get.names.size(); i++) {
						if (StringUtil::CIEquals(get.names[i], col_ref.alias)) {
							physical_index = i;
							break;
						}
					}
				}

				if (physical_index == DConstants::INVALID_INDEX) {
					RLS_DEBUG_LOG(depth, "  WARNING: Column " << col_ref.alias << " not found in LogicalGet names!");
					// Fallback to original index if name lookup fails (should not happen for valid bound expressions)
					physical_index = col_ref.binding.column_index;
				}

				// 2. Check if this PHYSICAL index is in the LogicalGet's current projection (column_ids)
				bool found = false;
				idx_t projection_index = 0;
				for (idx_t i = 0; i < get.GetColumnIds().size(); i++) {
					if (get.GetColumnIds()[i] == ColumnIndex(physical_index)) {
						found = true;
						projection_index = i;
						break;
					}
				}

				// 3. If not found in projection, add it to the LogicalGet
				if (!found) {
					RLS_DEBUG_LOG(depth, "  Adding physical column " << physical_index << " (" << col_ref.alias << ") to projection");
					get.AddColumnId(physical_index);
					get.ResolveOperatorTypes();
					projection_index = get.GetColumnIds().size() - 1;
				} else {
					RLS_DEBUG_LOG(depth, "  Column " << col_ref.alias << " already present at projection index " << projection_index);
				}
				
				// 4. Update the expression's column_index to the new projection index
				col_ref.binding.column_index = projection_index;
				break;
			}
		}
	}

	// Recursively check children
	ExpressionIterator::EnumerateChildren(expr, [&](Expression &child) {
		RemapAndAddColumns(child, get, depth);
	});
}

// Recursively applies RLS filters to table scan operations in the query plan
void ApplyRLSToQueryPlan(OptimizerExtensionInput &input, unique_ptr<LogicalOperator> &plan, int depth = 0) {
	if (!plan) {
		return;
	}

	RLS_DEBUG_LOG(depth, "Operator: " << LogicalOperatorToString(plan->type)
	              << " (children: " << plan->children.size() << ")");

	// Process current node if it's a table scan
	if (plan->type == LogicalOperatorType::LOGICAL_GET) {
		auto &get = plan->Cast<LogicalGet>();

		RLS_DEBUG_LOG(depth, "LogicalGet - function: " << get.function.name
		              << ", columns: " << get.GetColumnIds().size());
		if (RLS_DEBUG_ENABLED) {
			for (auto &col_id : get.GetColumnIds()) {
				RLS_DEBUG_LOG(depth, "  Column ID: " << col_id.GetPrimaryIndex());
			}
		}

		// Only apply RLS to sequential scans and avoid already filtered tables
		if (get.function.name == "seq_scan") {
			auto rls_condition = CreateRLSFilterCondition(input, get);

			// If RLS policies exist, apply them
			if (rls_condition) {
				RLS_DEBUG_LOG(depth, "Applying RLS filter with robust remapping");

				// 1. Capture original state
				idx_t old_table_index = get.table_index;
				idx_t original_output_size = get.GetColumnIds().size();
				
				// 2. Assign a NEW internal table index to the LogicalGet
				// This prevents conflicts between the scan's new wider schema and
				// expectations of parent operators that refer to the old_table_index.
				idx_t new_table_index = input.optimizer.binder.GenerateTableIndex();
				get.table_index = new_table_index;
				
				RLS_DEBUG_LOG(depth, "Swapping table index " << old_table_index << " -> " << new_table_index);

				// 3. Remap RLS condition to use the NEW table index
				RemapColumnBindings(*rls_condition, new_table_index, depth);

				// 4. Ensure all columns needed by the RLS filter are available in the scan
				RemapAndAddColumns(*rls_condition, get, depth);

				if (RLS_DEBUG_ENABLED) {
					RLS_DEBUG_LOG(depth, "After RemapAndAddColumns, LogicalGet(" << new_table_index << ") columns: " << get.GetColumnIds().size());
					for (auto &col_id : get.GetColumnIds()) {
						RLS_DEBUG_LOG(depth, "  Column ID: " << col_id.GetPrimaryIndex());
					}
				}

				// 5. Wrap the GET with a LogicalFilter
				auto filter = make_uniq<LogicalFilter>(std::move(rls_condition));
				filter->children.emplace_back(std::move(plan));
				filter->ResolveOperatorTypes();
				filter->EstimateCardinality(input.context);

				// 6. Wrap the Filter with a LogicalProjection that RESTORES the original table index
				// and original schema, making RLS completely transparent to parents.
				vector<unique_ptr<Expression>> projection_list;
				for (idx_t i = 0; i < original_output_size; i++) {
					// Map original output columns from the scan (via filter)
					projection_list.push_back(make_uniq<BoundColumnRefExpression>(
						filter->types[i], ColumnBinding(new_table_index, i)));
				}

				auto projection = make_uniq<LogicalProjection>(old_table_index, std::move(projection_list));
				projection->children.emplace_back(std::move(filter));
				projection->ResolveOperatorTypes();
				projection->EstimateCardinality(input.context);

				plan = std::move(projection);
				
				RLS_DEBUG_LOG(depth, "RLS wrapper complete. Root is now LogicalProjection(" << old_table_index << ")");
				
				// Don't recurse into children after wrapping
				return;
			}
		}
	}

	// Recursively process children
	for (auto &child : plan->children) {
		ApplyRLSToQueryPlan(input, child, depth + 1);
	}
}
// Entry point for RLS optimization - called by DuckDB optimizer
void RLSOptimizerEntryPoint(OptimizerExtensionInput &input, unique_ptr<LogicalOperator> &plan) {
	try {
		ApplyRLSToQueryPlan(input, plan);
	} catch (const Exception &e) {
		// If RLS application fails, log the error but don't crash the query
		// This allows queries to continue without RLS if there are issues
		return;
	}

	if (plan->type == LogicalOperatorType::LOGICAL_EXPLAIN) {
		plan->Print();
	}
}

RLSOptimizerExtension::RLSOptimizerExtension() {
	pre_optimize_function = RLSOptimizerEntryPoint;
}
} // namespace duckdb
