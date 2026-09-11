#define DUCKDB_EXTENSION_MAIN

#include "quack_extension.hpp"

#include "duckdb.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/main/extension_util.hpp"
#include "rls/policy_functions.hpp"
#include "rls/rls_optimizer.hpp"

// OpenSSL linked through vcpkg
#include <openssl/opensslv.h>

namespace duckdb {

inline void QuackFunction(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &input_vector = args.data[0];
	UnaryExecutor::Execute<string_t, string_t>(input_vector, result, args.size(), [&](string_t input) {
		return StringVector::AddString(result, "🦆 Quack! " + input.GetString() + " 🦆");
	});
}

inline void QuackOpenSSLVersionScalarFun(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &name_vector = args.data[0];
	UnaryExecutor::Execute<string_t, string_t>(name_vector, result, args.size(), [&](string_t name) {
		return StringVector::AddString(result, "Quack " + name.GetString() + ", my linked OpenSSL version is " +
		                                           OPENSSL_VERSION_TEXT);
	});
}

static void LoadInternal(DatabaseInstance &instance) {
	ExtensionUtil::RegisterFunction(
	    instance, ScalarFunction("quack", {LogicalType::VARCHAR}, LogicalType::VARCHAR, QuackFunction));
	ExtensionUtil::RegisterFunction(instance, ScalarFunction("quack_openssl_version", {LogicalType::VARCHAR},
	                                                         LogicalType::VARCHAR, QuackOpenSSLVersionScalarFun));

	// Policies live in the DatabaseInstance object cache rather than in SQL tables, so there is no
	// schema to bootstrap here and no way for a query to reach or rewrite them.
	RegisterRLSFunctions(instance);

	auto &config = DBConfig::GetConfig(instance);
	config.optimizer_extensions.push_back(RLSOptimizerExtension());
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
