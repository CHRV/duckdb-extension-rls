#define DUCKDB_EXTENSION_MAIN

#include "rls_extension.hpp"

#include "duckdb.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/connection_manager.hpp"
#include "duckdb/main/settings.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/planner/extension_callback.hpp"
#include "rls/policy_functions.hpp"
#include "rls/policy_transaction.hpp"
#include "rls/rls_optimizer.hpp"
#include "rls/statement_parser.hpp"

namespace duckdb {

//! The transaction state carries the guard that refuses a query running with enforcement switched
//! off, and a ClientContextState only gets its hooks called once it is registered. Registering it
//! when the connection opens rather than when RLS is first touched is what makes the guard cover a
//! session's very first statement.
class RLSConnectionCallback : public ExtensionCallback {
public:
	void OnConnectionOpened(ClientContext &context) override {
		RLSTransactionState::Get(context);
	}
};

static void LoadInternal(ExtensionLoader &loader) {
	// The policies a query is filtered by live in the DatabaseInstance object cache, so there is no
	// way for a query to reach or rewrite them. Their persisted copy is a table in the database it
	// protects, but nothing is bootstrapped here: the log is created by the first policy change that
	// needs it, inside that change's own transaction, so a database nobody declares a policy on never
	// grows one.
	RegisterRLSFunctions(loader);

	auto &config = DBConfig::GetConfig(loader.GetDatabaseInstance());
	OptimizerExtension::Register(config, RLSOptimizerExtension());
	ParserExtension::Register(config, RLSParserExtension());
	// ALTER TABLE ... ROW LEVEL SECURITY only reaches the extension through the parser override,
	// and overrides are off unless a database opts in. The override looks at every query and
	// declines everything that is not this one statement, which under either non-default setting
	// leaves the query to be parsed normally. STRICT rather than FALLBACK because only STRICT
	// surfaces the error the override reports for a statement it has claimed and found malformed;
	// under FALLBACK that error is dropped and DuckDB's own syntax error takes its place. Set here
	// rather than left to the embedder, because the statement syntax would otherwise be
	// half-present and fail confusingly.
	Settings::Set<AllowParserOverrideExtensionSetting>(loader.GetDatabaseInstance(), SetScope::GLOBAL,
	                                                   Value("STRICT"));
	ExtensionCallback::Register(config, make_shared_ptr<RLSConnectionCallback>());
	// The callback above only reaches a connection opened from here on. A client has to already hold
	// an open connection to have issued LOAD rls in the first place, and an embedding application may
	// have others open besides - none of them ever received OnConnectionOpened, so without this loop
	// their next statement would run with no RLS state registered and no QueryBegin to replay the
	// policy log. Walking the connection list once, right here, is what backfills them.
	for (auto &connection : ConnectionManager::Get(loader.GetDatabaseInstance()).GetConnectionList()) {
		RLSTransactionState::Get(*connection);
	}
}

void RlsExtension::Load(ExtensionLoader &loader) {
	LoadInternal(loader);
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

DUCKDB_CPP_EXTENSION_ENTRY(rls, loader) { // NOLINT
	duckdb::LoadInternal(loader);
}
}
