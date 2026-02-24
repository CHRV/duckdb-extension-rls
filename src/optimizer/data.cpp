
#include "duckdb.hpp"
#include "optimizer/data.hpp"
#include "optimizer/policy_loader.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/main/extension_util.hpp"
namespace duckdb {

// Removed obsolete PolicyTable class and related hardcoded policy storage

// Removed obsolete RLSPolicyInit function

// Enables Row Level Security for a specified table
static void EnableRLSFunction(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &schema_vector = args.data[0];
	auto &table_vector = args.data[1];

	UnaryExecutor::Execute<string_t, bool>(schema_vector, result, args.size(), [&](string_t schema) {
		auto table_name = table_vector.GetValue(0).ToString();
		auto schema_name = schema.GetString();

		// Get database instance from the state context
		auto &context = state.GetContext();
		auto &db_instance = DatabaseInstance::GetDatabase(context);
		auto conn = Connection(db_instance);

		try {
			// Check if table already exists in rls.tables
			auto check_query = StringUtil::Format(
				"SELECT COUNT(*) FROM rls.tables WHERE schema_name = '%s' AND table_name = '%s'",
				schema_name, table_name
			);
			auto check_result = conn.Query(check_query);

			if (check_result->HasError()) {
				throw InternalException("Failed to check existing RLS table registration: " + check_result->GetError());
			}

			auto count_value = check_result->GetValue(0, 0);
			auto count = count_value.GetValue<int64_t>();

			if (count > 0) {
				// Table already registered, update enable flag to true and ensure table_oid is populated
				try {
					// Get table OID using PolicyLoader helper
					uint64_t table_oid = PolicyLoader::GetTableOID(context, schema_name, table_name);

					auto update_query = StringUtil::Format(
						"UPDATE rls.tables SET enable = true, table_oid = %llu WHERE schema_name = '%s' AND table_name = '%s'",
						table_oid, schema_name, table_name
					);
					auto update_result = conn.Query(update_query);

					if (update_result->HasError()) {
						throw InternalException("Failed to enable RLS for table: " + update_result->GetError());
					}
				} catch (const Exception &e) {
					// Fallback to updating without OID if OID retrieval fails
					auto update_query = StringUtil::Format(
						"UPDATE rls.tables SET enable = true WHERE schema_name = '%s' AND table_name = '%s'",
						schema_name, table_name
					);
					auto update_result = conn.Query(update_query);

					if (update_result->HasError()) {
						throw InternalException("Failed to enable RLS for table: " + update_result->GetError());
					}
				}
			} else {
				// Register new table with RLS enabled and table OID
				try {
					// Get table OID using PolicyLoader helper
					uint64_t table_oid = PolicyLoader::GetTableOID(context, schema_name, table_name);

					auto insert_query = StringUtil::Format(
						"INSERT INTO rls.tables (table_oid, schema_name, table_name, enable) VALUES (%llu, '%s', '%s', true)",
						table_oid, schema_name, table_name
					);
					auto insert_result = conn.Query(insert_query);

					if (insert_result->HasError()) {
						throw InternalException("Failed to register table for RLS: " + insert_result->GetError());
					}
				} catch (const Exception &e) {
					// Fallback to registering without OID if OID retrieval fails
					auto insert_query = StringUtil::Format(
						"INSERT INTO rls.tables (schema_name, table_name, enable) VALUES ('%s', '%s', true)",
						schema_name, table_name
					);
					auto insert_result = conn.Query(insert_query);

					if (insert_result->HasError()) {
						throw InternalException("Failed to register table for RLS: " + insert_result->GetError());
					}
				}
			}

			// Invalidate cache for this table (both schema/table name and OID-based keys)
			PolicyLoader::InvalidateCache(schema_name, table_name);
			try {
				// Also invalidate OID-based cache key
				uint64_t table_oid = PolicyLoader::GetTableOID(context, schema_name, table_name);
				PolicyLoader::InvalidateCache(table_oid);
			} catch (const Exception &e) {
				// If OID lookup fails, just continue (schema/table name invalidation should be sufficient)
			}

			return true;
		} catch (const std::exception &e) {
			throw InternalException("Error enabling RLS: " + string(e.what()));
		}
	});
}

// Disables Row Level Security for a specified table
static void DisableRLSFunction(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &schema_vector = args.data[0];
	auto &table_vector = args.data[1];

	UnaryExecutor::Execute<string_t, bool>(schema_vector, result, args.size(), [&](string_t schema) {
		auto table_name = table_vector.GetValue(0).ToString();
		auto schema_name = schema.GetString();

		// Get database instance from the state context
		auto &context = state.GetContext();
		auto &db_instance = DatabaseInstance::GetDatabase(context);
		auto conn = Connection(db_instance);

		try {
			// Check if table exists in rls.tables
			auto check_query = StringUtil::Format(
				"SELECT COUNT(*) FROM rls.tables WHERE schema_name = '%s' AND table_name = '%s'",
				schema_name, table_name
			);
			auto check_result = conn.Query(check_query);

			if (check_result->HasError()) {
				throw InternalException("Failed to check RLS table registration: " + check_result->GetError());
			}

			auto count_value = check_result->GetValue(0, 0);
			auto count = count_value.GetValue<int64_t>();

			if (count > 0) {
				// Table is registered, update enable flag to false
				auto update_query = StringUtil::Format(
					"UPDATE rls.tables SET enable = false WHERE schema_name = '%s' AND table_name = '%s'",
					schema_name, table_name
				);
				auto update_result = conn.Query(update_query);

				if (update_result->HasError()) {
					throw InternalException("Failed to disable RLS for table: " + update_result->GetError());
				}
			}
			// If table is not registered, we silently succeed (no-op)

			// Invalidate cache for this table (both schema/table name and OID-based keys)
			PolicyLoader::InvalidateCache(schema_name, table_name);
			try {
				// Also invalidate OID-based cache key
				uint64_t table_oid = PolicyLoader::GetTableOID(context, schema_name, table_name);
				PolicyLoader::InvalidateCache(table_oid);
			} catch (const Exception &e) {
				// If OID lookup fails, just continue (schema/table name invalidation should be sufficient)
			}

			return true;
		} catch (const std::exception &e) {
			throw InternalException("Error disabling RLS: " + string(e.what()));
		}
	});
}



// Creates a new RLS policy for a specified table
static void CreatePolicyFunction(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &policy_name_vector = args.data[0];
	auto &table_name_vector = args.data[1];
	auto &condition_vector = args.data[2];

	UnaryExecutor::Execute<string_t, bool>(policy_name_vector, result, args.size(), [&](string_t policy_name) {
		auto table_name = table_name_vector.GetValue(0).ToString();
		auto condition = condition_vector.GetValue(0).ToString();

		// Get database instance from the state context
		auto &context = state.GetContext();
		auto &db_instance = DatabaseInstance::GetDatabase(context);
		auto conn = Connection(db_instance);

		try {
			// First, find the table_id from rls.tables
			auto table_query = StringUtil::Format(
				"SELECT id FROM rls.tables WHERE table_name = '%s'",
				table_name
			);
			auto table_result = conn.Query(table_query);

			if (table_result->HasError()) {
				throw InternalException("Failed to find table in RLS registry: " + table_result->GetError());
			}

			if (table_result->RowCount() == 0) {
				throw InternalException("Table '" + table_name + "' is not registered for RLS. Use enable_rls() first.");
			}

			auto table_id = table_result->GetValue(0, 0).GetValue<int64_t>();

			// Check if policy with same name already exists for this table
			auto check_query = StringUtil::Format(
				"SELECT COUNT(*) FROM rls.policies WHERE policy_name = ? AND table_id = ?",
				policy_name.GetString(), table_id
			);

			// Use a simpler approach - prepare the statement manually
			string policy_name_str = policy_name.GetString();
			string condition_str = condition;

			// Simple check query using string formatting with proper escaping
			auto check_query_formatted = StringUtil::Format(
				"SELECT COUNT(*) FROM rls.policies WHERE policy_name = '%s' AND table_id = %lld",
				StringUtil::Replace(policy_name_str, "'", "''"), table_id
			);
			auto check_result = conn.Query(check_query_formatted);

			if (check_result->HasError()) {
				throw InternalException("Failed to check existing policy: " + check_result->GetError());
			}

			auto count = check_result->GetValue(0, 0).GetValue<int64_t>();
			if (count > 0) {
				throw InternalException("Policy '" + policy_name.GetString() + "' already exists for table '" + table_name + "'");
			}

			// Use proper escaping for the condition by doubling single quotes
			string escaped_condition = condition_str;
			StringUtil::Replace(escaped_condition, "'", "''");

			// Use the sequence for ID generation instead of manual calculation
			auto insert_query = StringUtil::Format(
				"INSERT INTO rls.policies (policy_name, table_id, permissive, cmd, qual) VALUES ('%s', %lld, true, 'SELECT', '%s')",
				StringUtil::Replace(policy_name_str, "'", "''"), table_id, escaped_condition
			);
			auto insert_result = conn.Query(insert_query);

			if (insert_result->HasError()) {
				throw InternalException("Failed to create policy: " + insert_result->GetError());
			}

			// Invalidate cache for this table since policies changed (both schema/table name and OID-based keys)
			PolicyLoader::InvalidateCache("main", table_name); // Use 'main' as default schema
			PolicyLoader::InvalidateCache("public", table_name); // Also invalidate 'public' for compatibility
			try {
				// Also invalidate OID-based cache key
				uint64_t table_oid = PolicyLoader::GetTableOID(context, "main", table_name);
				PolicyLoader::InvalidateCache(table_oid);
			} catch (const Exception &e) {
				// If OID lookup fails, try with 'public' schema
				try {
					uint64_t table_oid = PolicyLoader::GetTableOID(context, "public", table_name);
					PolicyLoader::InvalidateCache(table_oid);
				} catch (const Exception &e2) {
					// If both fail, just continue (schema/table name invalidation should be sufficient)
				}
			}

			return true;
		} catch (const std::exception &e) {
			throw InternalException("Error creating policy: " + string(e.what()));
		}
	});
}

// Drops an existing RLS policy from a specified table
static void DropPolicyFunction(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &policy_name_vector = args.data[0];
	auto &table_name_vector = args.data[1];

	UnaryExecutor::Execute<string_t, bool>(policy_name_vector, result, args.size(), [&](string_t policy_name) {
		auto table_name = table_name_vector.GetValue(0).ToString();

		// Get database instance from the state context
		auto &context = state.GetContext();
		auto &db_instance = DatabaseInstance::GetDatabase(context);
		auto conn = Connection(db_instance);

		try {
			// First, find the table_id from rls.tables
			auto table_query = StringUtil::Format(
				"SELECT id FROM rls.tables WHERE table_name = '%s'",
				table_name
			);
			auto table_result = conn.Query(table_query);

			if (table_result->HasError()) {
				throw InternalException("Failed to find table in RLS registry: " + table_result->GetError());
			}

			if (table_result->RowCount() == 0) {
				throw InternalException("Table '" + table_name + "' is not registered for RLS.");
			}

			auto table_id = table_result->GetValue(0, 0).GetValue<int64_t>();

			// Escape single quotes in policy name
			string escaped_policy_name = policy_name.GetString();
			StringUtil::Replace(escaped_policy_name, "'", "''");

			// Check if policy exists for this table
			auto check_query = StringUtil::Format(
				"SELECT COUNT(*) FROM rls.policies WHERE policy_name = '%s' AND table_id = %lld",
				escaped_policy_name, table_id
			);
			auto check_result = conn.Query(check_query);

			if (check_result->HasError()) {
				throw InternalException("Failed to check policy existence: " + check_result->GetError());
			}

			auto count = check_result->GetValue(0, 0).GetValue<int64_t>();
			if (count == 0) {
				throw InternalException("Policy '" + policy_name.GetString() + "' does not exist for table '" + table_name + "'");
			}

			// Delete the policy
			auto delete_query = StringUtil::Format(
				"DELETE FROM rls.policies WHERE policy_name = '%s' AND table_id = %lld",
				escaped_policy_name, table_id
			);
			auto delete_result = conn.Query(delete_query);

			if (delete_result->HasError()) {
				throw InternalException("Failed to drop policy: " + delete_result->GetError());
			}

			// Invalidate cache for this table since policies changed (both schema/table name and OID-based keys)
			PolicyLoader::InvalidateCache("main", table_name); // Use 'main' as default schema
			PolicyLoader::InvalidateCache("public", table_name); // Also invalidate 'public' for compatibility
			try {
				// Also invalidate OID-based cache key
				uint64_t table_oid = PolicyLoader::GetTableOID(context, "main", table_name);
				PolicyLoader::InvalidateCache(table_oid);
			} catch (const Exception &e) {
				// If OID lookup fails, try with 'public' schema
				try {
					uint64_t table_oid = PolicyLoader::GetTableOID(context, "public", table_name);
					PolicyLoader::InvalidateCache(table_oid);
				} catch (const Exception &e2) {
					// If both fail, just continue (schema/table name invalidation should be sufficient)
				}
			}

			return true;
		} catch (const std::exception &e) {
			throw InternalException("Error dropping policy: " + string(e.what()));
		}
	});
}

// Removed obsolete PolicyBind and GetPolicyScalarFunction - replaced by database-driven policy system

void InitRLSFunctions(DatabaseInstance &instance) {
	// Register enable_rls function
	auto enable_rls_function =
	    ScalarFunction("enable_rls", {LogicalType::VARCHAR, LogicalType::VARCHAR},
	                   LogicalType::BOOLEAN, EnableRLSFunction);

	// Register disable_rls function
	auto disable_rls_function =
	    ScalarFunction("disable_rls", {LogicalType::VARCHAR, LogicalType::VARCHAR},
	                   LogicalType::BOOLEAN, DisableRLSFunction);

	auto create_policy_function =
	    ScalarFunction("create_policy", {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR},
	                   LogicalType::BOOLEAN, CreatePolicyFunction);

	// Register drop_policy function
	auto drop_policy_function =
	    ScalarFunction("drop_policy", {LogicalType::VARCHAR, LogicalType::VARCHAR},
	                   LogicalType::BOOLEAN, DropPolicyFunction);

	ExtensionUtil::RegisterFunction(instance, enable_rls_function);
	ExtensionUtil::RegisterFunction(instance, disable_rls_function);
	ExtensionUtil::RegisterFunction(instance, create_policy_function);
	ExtensionUtil::RegisterFunction(instance, drop_policy_function);
}
} // namespace duckdb
