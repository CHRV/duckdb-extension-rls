#include "optimizer/policy_loader.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/main/query_result.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/catalog/catalog.hpp"
#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/schema_catalog_entry.hpp"
#include <unordered_map>
#include <mutex>
#include <chrono>

namespace duckdb {

// Policy cache entry with timestamp for expiration
struct PolicyCacheEntry {
	vector<RLSPolicy> policies;
	bool rls_enabled;
	std::chrono::steady_clock::time_point timestamp;

	PolicyCacheEntry() : rls_enabled(false), timestamp(std::chrono::steady_clock::now()) {}
	PolicyCacheEntry(vector<RLSPolicy> policies, bool enabled)
		: policies(std::move(policies)), rls_enabled(enabled), timestamp(std::chrono::steady_clock::now()) {}
};

// Global policy cache with mutex for thread safety
static std::unordered_map<string, PolicyCacheEntry> policy_cache;
static std::mutex cache_mutex;

// Cache expiration time (5 minutes)
static const std::chrono::minutes CACHE_EXPIRATION_TIME(5);

// Helper function to generate cache key from schema and table name
static string GenerateCacheKey(const string &schema, const string &table) {
	return schema + "." + table;
}

// Helper function to generate cache key from table OID
static string GenerateCacheKey(uint64_t table_oid) {
	return "oid:" + std::to_string(table_oid);
}

vector<RLSPolicy> PolicyLoader::LoadPoliciesForTable(ClientContext &context, const string &schema, const string &table) {
	string cache_key = GenerateCacheKey(schema, table);
	auto now = std::chrono::steady_clock::now();

	// Check cache first
	{
		std::lock_guard<std::mutex> lock(cache_mutex);
		auto cache_it = policy_cache.find(cache_key);
		if (cache_it != policy_cache.end()) {
			// Check if cache entry is still valid
			if (now - cache_it->second.timestamp < CACHE_EXPIRATION_TIME) {
				// Return cached policies if RLS is enabled, empty vector otherwise
				return cache_it->second.rls_enabled ? cache_it->second.policies : vector<RLSPolicy>();
			} else {
				// Remove expired entry
				policy_cache.erase(cache_it);
			}
		}
	}

	vector<RLSPolicy> policies;
	bool rls_enabled = false;

	try {
		Connection conn(*context.db);

		// Optimized SQL query to load policies and check RLS status in one query
		auto query = StringUtil::Format(
			"SELECT p.policy_name, p.qual, p.permissive, p.cmd, t.enable "
			"FROM rls.tables t "
			"LEFT JOIN rls.policies p ON p.table_id = t.id "
			"WHERE t.schema_name = '%s' AND t.table_name = '%s'",
			schema, table
		);

		auto result = conn.Query(query);

		if (result->HasError()) {
			// If tables don't exist or query fails, cache negative result
			std::lock_guard<std::mutex> lock(cache_mutex);
			policy_cache[cache_key] = PolicyCacheEntry(vector<RLSPolicy>(), false);
			return policies;
		}

		// Parse results
		for (idx_t row = 0; row < result->RowCount(); row++) {
			bool table_enabled = result->GetValue(4, row).GetValue<bool>();
			rls_enabled = table_enabled;

			// Only add policies if RLS is enabled and policy data exists
			if (table_enabled && !result->GetValue(0, row).IsNull()) {
				RLSPolicy policy;
				policy.policy_name = result->GetValue(0, row).ToString();
				policy.condition = result->GetValue(1, row).ToString();
				policy.permissive = result->GetValue(2, row).GetValue<bool>();
				policy.command = result->GetValue(3, row).ToString();
				policies.push_back(policy);
			}
		}

	} catch (const Exception &e) {
		// Handle database errors gracefully by caching negative result
		std::lock_guard<std::mutex> lock(cache_mutex);
		policy_cache[cache_key] = PolicyCacheEntry(vector<RLSPolicy>(), false);
		return policies;
	}

	// Cache the result
	{
		std::lock_guard<std::mutex> lock(cache_mutex);
		policy_cache[cache_key] = PolicyCacheEntry(policies, rls_enabled);
	}

	return rls_enabled ? policies : vector<RLSPolicy>();
}

bool PolicyLoader::IsRLSEnabled(ClientContext &context, const string &schema, const string &table) {
	string cache_key = GenerateCacheKey(schema, table);
	auto now = std::chrono::steady_clock::now();

	// Check cache first
	{
		std::lock_guard<std::mutex> lock(cache_mutex);
		auto cache_it = policy_cache.find(cache_key);
		if (cache_it != policy_cache.end()) {
			// Check if cache entry is still valid
			if (now - cache_it->second.timestamp < CACHE_EXPIRATION_TIME) {
				return cache_it->second.rls_enabled;
			} else {
				// Remove expired entry
				policy_cache.erase(cache_it);
			}
		}
	}

	// If not in cache, load policies which will populate the cache
	LoadPoliciesForTable(context, schema, table);

	// Now check cache again
	{
		std::lock_guard<std::mutex> lock(cache_mutex);
		auto cache_it = policy_cache.find(cache_key);
		if (cache_it != policy_cache.end()) {
			return cache_it->second.rls_enabled;
		}
	}

	// Fallback if cache population failed
	return false;
}

void PolicyLoader::InvalidateCache(const string &schema, const string &table) {
	string cache_key = GenerateCacheKey(schema, table);
	std::lock_guard<std::mutex> lock(cache_mutex);
	policy_cache.erase(cache_key);
}

void PolicyLoader::ClearCache() {
	std::lock_guard<std::mutex> lock(cache_mutex);
	policy_cache.clear();
}

// OID-based LoadPoliciesForTable method
vector<RLSPolicy> PolicyLoader::LoadPoliciesForTable(ClientContext &context, uint64_t table_oid) {
	string cache_key = GenerateCacheKey(table_oid);
	auto now = std::chrono::steady_clock::now();

	// Check cache first
	{
		std::lock_guard<std::mutex> lock(cache_mutex);
		auto cache_it = policy_cache.find(cache_key);
		if (cache_it != policy_cache.end()) {
			// Check if cache entry is still valid
			if (now - cache_it->second.timestamp < CACHE_EXPIRATION_TIME) {
				// Return cached policies if RLS is enabled, empty vector otherwise
				return cache_it->second.rls_enabled ? cache_it->second.policies : vector<RLSPolicy>();
			} else {
				// Remove expired entry
				policy_cache.erase(cache_it);
			}
		}
	}

	vector<RLSPolicy> policies;
	bool rls_enabled = false;

	try {
		Connection conn(*context.db);

		// Optimized SQL query to load policies and check RLS status using table_oid
		auto query = StringUtil::Format(
			"SELECT p.policy_name, p.qual, p.permissive, p.cmd, t.enable "
			"FROM rls.tables t "
			"LEFT JOIN rls.policies p ON p.table_id = t.id "
			"WHERE t.table_oid = %llu",
			table_oid
		);

		auto result = conn.Query(query);

		if (result->HasError()) {
			// If tables don't exist or query fails, cache negative result
			std::lock_guard<std::mutex> lock(cache_mutex);
			policy_cache[cache_key] = PolicyCacheEntry(vector<RLSPolicy>(), false);
			return policies;
		}

		// Parse results
		for (idx_t row = 0; row < result->RowCount(); row++) {
			bool table_enabled = result->GetValue(4, row).GetValue<bool>();
			rls_enabled = table_enabled;

			// Only add policies if RLS is enabled and policy data exists
			if (table_enabled && !result->GetValue(0, row).IsNull()) {
				RLSPolicy policy;
				policy.policy_name = result->GetValue(0, row).ToString();
				policy.condition = result->GetValue(1, row).ToString();
				policy.permissive = result->GetValue(2, row).GetValue<bool>();
				policy.command = result->GetValue(3, row).ToString();
				policies.push_back(policy);
			}
		}

	} catch (const Exception &e) {
		// Handle database errors gracefully by caching negative result
		std::lock_guard<std::mutex> lock(cache_mutex);
		policy_cache[cache_key] = PolicyCacheEntry(vector<RLSPolicy>(), false);
		return policies;
	}

	// Cache the result
	{
		std::lock_guard<std::mutex> lock(cache_mutex);
		policy_cache[cache_key] = PolicyCacheEntry(policies, rls_enabled);
	}

	return rls_enabled ? policies : vector<RLSPolicy>();
}

// OID-based IsRLSEnabled method
bool PolicyLoader::IsRLSEnabled(ClientContext &context, uint64_t table_oid) {
	string cache_key = GenerateCacheKey(table_oid);
	auto now = std::chrono::steady_clock::now();

	// Check cache first
	{
		std::lock_guard<std::mutex> lock(cache_mutex);
		auto cache_it = policy_cache.find(cache_key);
		if (cache_it != policy_cache.end()) {
			// Check if cache entry is still valid
			if (now - cache_it->second.timestamp < CACHE_EXPIRATION_TIME) {
				return cache_it->second.rls_enabled;
			} else {
				// Remove expired entry
				policy_cache.erase(cache_it);
			}
		}
	}

	// If not in cache, load policies which will populate the cache
	LoadPoliciesForTable(context, table_oid);

	// Now check cache again
	{
		std::lock_guard<std::mutex> lock(cache_mutex);
		auto cache_it = policy_cache.find(cache_key);
		if (cache_it != policy_cache.end()) {
			return cache_it->second.rls_enabled;
		}
	}

	// Fallback if cache population failed
	return false;
}

// OID-based cache invalidation
void PolicyLoader::InvalidateCache(uint64_t table_oid) {
	string cache_key = GenerateCacheKey(table_oid);
	std::lock_guard<std::mutex> lock(cache_mutex);
	policy_cache.erase(cache_key);
}

uint64_t PolicyLoader::GetTableOID(ClientContext &context, const string &schema, const string &table) {
	try {
		// Use a SQL query to get the table OID from the system catalog
		// This is more reliable than using the catalog API directly
		Connection conn(*context.db);

		// DuckDB uses 'main' as the default schema name, but users often refer to it as 'public'
		string actual_schema = schema;
		if (schema == "public") {
			actual_schema = "main";
		}

		auto query = StringUtil::Format(
			"SELECT table_oid FROM duckdb_tables() WHERE schema_name = '%s' AND table_name = '%s'",
			actual_schema, table
		);

		auto result = conn.Query(query);

		if (result->HasError()) {
			throw CatalogException("Failed to query table OID: %s", result->GetError());
		}

		if (result->RowCount() == 0) {
			throw CatalogException("Table '%s.%s' not found", schema, table);
		}

		// Get the table OID from the result
		auto oid_value = result->GetValue(0, 0);
		if (oid_value.IsNull()) {
			throw CatalogException("Table OID is null for '%s.%s'", schema, table);
		}

		return oid_value.GetValue<uint64_t>();

	} catch (const Exception &e) {
		// Re-throw with more context
		throw CatalogException("Failed to get table OID for '%s.%s': %s", schema, table, e.what());
	}
}

} // namespace duckdb