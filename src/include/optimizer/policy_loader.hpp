#pragma once

#include "duckdb/main/client_context.hpp"
#include <string>
#include <vector>

namespace duckdb {

struct RLSPolicy {
	string policy_name;
	string condition;
	bool permissive;
	string command;
};

class PolicyLoader {
public:
	// Enhanced methods using table OID
	static vector<RLSPolicy> LoadPoliciesForTable(ClientContext &context, uint64_t table_oid);
	static bool IsRLSEnabled(ClientContext &context, uint64_t table_oid);

	// Legacy methods for backward compatibility
	static vector<RLSPolicy> LoadPoliciesForTable(ClientContext &context, const string &schema, const string &table);
	static bool IsRLSEnabled(ClientContext &context, const string &schema, const string &table);

	// Cache management
	static void InvalidateCache(const string &schema, const string &table);
	static void InvalidateCache(uint64_t table_oid);
	static void ClearCache();

	// Helper method to get table OID from schema and table name
	static uint64_t GetTableOID(ClientContext &context, const string &schema, const string &table);
};

} // namespace duckdb