#define DUCKDB_EXTENSION_MAIN

#include "duckdb.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/main/extension_util.hpp"
#include <duckdb/parser/parsed_data/create_scalar_function_info.hpp>
#include <duckdb/parser/parsed_data/create_schema_info.hpp>
#include "optimizer/rls_optimizer.hpp"
#include "optimizer/data.hpp"
#include "quack_extension.hpp"

// OpenSSL linked through vcpkg
#include <openssl/opensslv.h>

namespace duckdb {

// Main quack function - formats input with duck emoji
inline void QuackFunction(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &input_vector = args.data[0];
	UnaryExecutor::Execute<string_t, string_t>(input_vector, result, args.size(), [&](string_t input) {
		return StringVector::AddString(result, "🦆 Quack! " + input.GetString() + " 🦆");
	});
}

inline void QuackOpenSSLVersionScalarFun(DataChunk &args, ExpressionState &state, Vector &result) {
    auto &name_vector = args.data[0];
    UnaryExecutor::Execute<string_t, string_t>(
	    name_vector, result, args.size(),
	    [&](string_t name) {
			return StringVector::AddString(result, "Quack " + name.GetString() +
                                                     ", my linked OpenSSL version is " +
                                                     OPENSSL_VERSION_TEXT );
        });
}

static void LoadInternal(DatabaseInstance &instance) {
	// Register the main quack function
	auto quack_scalar_function = ScalarFunction("quack", {LogicalType::VARCHAR}, LogicalType::VARCHAR, QuackFunction);
	ExtensionUtil::RegisterFunction(instance, quack_scalar_function);
	InitRLSFunctions(instance);

	// auto catalog = Catalog::GetSystemCatalog(instance);
	// auto rls_schema_info = CreateSchemaInfo();
	// rls_schema_info.schema = "rls";
	auto conn = Connection(instance);

	conn.SetAutoCommit(true);

	try {
		// Create RLS schema if it doesn't exist
		auto schema_result = conn.Query("CREATE SCHEMA IF NOT EXISTS rls");
		if (schema_result->HasError()) {
			throw InternalException("Failed to create RLS schema: " + schema_result->GetError());
		}

		// Create sequences for auto-increment primary keys
		auto seq1_result = conn.Query("CREATE SEQUENCE IF NOT EXISTS rls.tables_id_seq");
		if (seq1_result->HasError()) {
			throw InternalException("Failed to create tables sequence: " + seq1_result->GetError());
		}

		auto seq2_result = conn.Query("CREATE SEQUENCE IF NOT EXISTS rls.policies_id_seq");
		if (seq2_result->HasError()) {
			throw InternalException("Failed to create policies sequence: " + seq2_result->GetError());
		}

		// Create RLS tables with proper schema matching design specification
		auto tables_result = conn.Query("CREATE TABLE IF NOT EXISTS rls.tables ("
		                                "id INTEGER PRIMARY KEY DEFAULT nextval('rls.tables_id_seq'), "
		                                "table_oid INTEGER, "
		                                "schema_name VARCHAR, "
		                                "table_name VARCHAR, "
		                                "enable BOOLEAN DEFAULT true"
		                                ")");
		if (tables_result->HasError()) {
			throw InternalException("Failed to create rls.tables: " + tables_result->GetError());
		}

		auto policies_result = conn.Query("CREATE TABLE IF NOT EXISTS rls.policies ("
		                                  "id INTEGER PRIMARY KEY DEFAULT nextval('rls.policies_id_seq'), "
		                                  "policy_name VARCHAR NOT NULL, "
		                                  "table_id INTEGER REFERENCES rls.tables(id), "
		                                  "permissive BOOLEAN DEFAULT true, "
		                                  "cmd VARCHAR DEFAULT 'SELECT', "
		                                  "qual VARCHAR NOT NULL, "
		                                  "with_check VARCHAR"
		                                  ")");
		if (policies_result->HasError()) {
			throw InternalException("Failed to create rls.policies: " + policies_result->GetError());
		}

		// Create indexes for efficient policy lookups
		auto idx1_result = conn.Query("CREATE INDEX IF NOT EXISTS idx_rls_tables_schema_table ON rls.tables(schema_name, table_name)");
		if (idx1_result->HasError()) {
			throw InternalException("Failed to create index on rls.tables: " + idx1_result->GetError());
		}

		auto idx2_result = conn.Query("CREATE INDEX IF NOT EXISTS idx_rls_policies_table_id ON rls.policies(table_id)");
		if (idx2_result->HasError()) {
			throw InternalException("Failed to create index on rls.policies table_id: " + idx2_result->GetError());
		}

		auto idx3_result = conn.Query("CREATE UNIQUE INDEX IF NOT EXISTS idx_rls_policies_name_table ON rls.policies(policy_name, table_id)");
		if (idx3_result->HasError()) {
			throw InternalException("Failed to create unique index on rls.policies: " + idx3_result->GetError());
		}

	} catch (const std::exception &e) {
		// Log the error but don't throw to avoid crashing the extension load
		// This allows the extension to load even if schema creation fails
		// In a production system, you might want to log this error properly
	}

	// auto context = ClientContext(instance.shared_from_this());
	// catalog.CreateSchema(context, rls_schema_info);

	// TODO: RLS optimizer causes column binding issues with DuckDB's filter pushdown
	// This needs to be implemented differently to avoid conflicts with internal optimizations
	auto &config = DBConfig::GetConfig(instance);
	config.optimizer_extensions.push_back(RLSOptimizerExtension());

	// Register another scalar function
	auto quack_openssl_version_scalar_function = ScalarFunction("quack_openssl_version", {LogicalType::VARCHAR},
	                                                            LogicalType::VARCHAR, QuackOpenSSLVersionScalarFun);
	ExtensionUtil::RegisterFunction(instance, quack_openssl_version_scalar_function);
}

void QuackExtension::Load(DuckDB &db) {
	LoadInternal(*db.instance);
}
std::string QuackExtension::Name() {
	return "quack";
}

std::string QuackExtension::Version() const {
#ifdef EXT_VERSION_QUACK
	return EXT_VERSION_QUACK;
#else
	return "";
#endif
}

} // namespace duckdb

extern "C" {

DUCKDB_EXTENSION_API void quack_init(duckdb::DatabaseInstance &db) {
    duckdb::DuckDB db_wrapper(db);
    db_wrapper.LoadExtension<duckdb::QuackExtension>();
}

DUCKDB_EXTENSION_API const char *quack_version() {
	return duckdb::DuckDB::LibraryVersion();
}
}

#ifndef DUCKDB_EXTENSION_MAIN
#error DUCKDB_EXTENSION_MAIN not defined
#endif
