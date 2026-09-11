#define DUCKDB_EXTENSION_MAIN

#include "rls_extension.hpp"

#include "duckdb.hpp"
#include "duckdb/main/config.hpp"
#include "rls/policy_functions.hpp"
#include "rls/rls_optimizer.hpp"
#include "rls/statement_parser.hpp"

namespace duckdb {

static void LoadInternal(DatabaseInstance &instance) {
	// Policies live in the DatabaseInstance object cache rather than in SQL tables, so there is no
	// schema to bootstrap here and no way for a query to reach or rewrite them.
	RegisterRLSFunctions(instance);

	auto &config = DBConfig::GetConfig(instance);
	config.optimizer_extensions.push_back(RLSOptimizerExtension());
	config.parser_extensions.push_back(RLSParserExtension());
}

void RlsExtension::Load(DuckDB &db) {
	LoadInternal(*db.instance);
}

std::string RlsExtension::Name() {
	return "rls";
}

std::string RlsExtension::Version() const {
#ifdef EXT_VERSION_RLS
	return EXT_VERSION_RLS;
#else
	return "";
#endif
}

} // namespace duckdb

extern "C" {

DUCKDB_EXTENSION_API void rls_init(duckdb::DatabaseInstance &db) {
	duckdb::DuckDB db_wrapper(db);
	db_wrapper.LoadExtension<duckdb::RlsExtension>();
}

DUCKDB_EXTENSION_API const char *rls_version() {
	return duckdb::DuckDB::LibraryVersion();
}
}

#ifndef DUCKDB_EXTENSION_MAIN
#error DUCKDB_EXTENSION_MAIN not defined
#endif
