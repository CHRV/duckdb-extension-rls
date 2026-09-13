// The bypass check has no SQL spelling - that is the point of it - so sqllogictest cannot reach
// the seam. This builds and runs a standalone program against the release library instead.
//
//     make test_bypass
//
// It installs the check an application doing its own authorisation would write: one that reads
// per-connection state SQL can neither write nor see.

#include "duckdb.hpp"
#include "rls/bypass.hpp"

#include <cstdio>

using namespace duckdb;

static int failures = 0;

static void Check(const char *what, bool ok) {
	printf("%-58s %s\n", what, ok ? "ok" : "FAILED");
	if (!ok) {
		failures++;
	}
}

static int64_t VisibleRows(Connection &connection) {
	auto result = connection.Query("SELECT count(*) FROM t");
	if (result->HasError()) {
		return -1;
	}
	return result->GetValue(0, 0).GetValue<int64_t>();
}

//! What an application's own authorisation state looks like: per connection, and reachable only
//! from C++ - registered_state is not addressable from SQL.
class ServiceAccountState : public ClientContextState {
public:
	static constexpr const char *REGISTERED_NAME = "test_service_account";
	bool is_service_account = false;
};

static bool ServiceAccountsBypass(ClientContext &context) {
	auto state = context.registered_state->Get<ServiceAccountState>(ServiceAccountState::REGISTERED_NAME);
	return state && state->is_service_account;
}

static void MarkServiceAccount(Connection &connection) {
	auto state = connection.context->registered_state->GetOrCreate<ServiceAccountState>(
	    ServiceAccountState::REGISTERED_NAME);
	state->is_service_account = true;
}

int main() {
	DuckDB db(nullptr);

	Connection setup(db);
	setup.Query("CREATE TABLE t (id INTEGER, owner VARCHAR)");
	setup.Query("INSERT INTO t VALUES (1, 'alice'), (2, 'bob')");
	setup.Query("CALL enable_rls('t')");
	setup.Query("CALL create_policy('own', 't', 'owner = getvariable(''app_user'')')");

	printf("\n-- the default check: the rls_bypass setting\n");
	{
		Connection alice(db);
		alice.Query("SET VARIABLE app_user = 'alice'");
		Check("filtered to start with", VisibleRows(alice) == 1);
		Check("SET rls_bypass is accepted", !alice.Query("SET rls_bypass = true")->HasError());
		Check("and switches enforcement off", VisibleRows(alice) == 2);
		alice.Query("SET rls_bypass = false");
	}

	RLSSetBypassCheck(*db.instance, ServiceAccountsBypass);

	printf("\n-- an installed check replaces it, rather than adding to it\n");
	{
		Connection alice(db);
		alice.Query("SET VARIABLE app_user = 'alice'");
		Check("a connection the check says no to is filtered", VisibleRows(alice) == 1);
		auto refused = alice.Query("SET rls_bypass = true");
		Check("SET rls_bypass = true is refused rather than ignored", refused->HasError());
		Check("and says why", refused->HasError() &&
		                         refused->GetError().find("installed by the embedding application") != string::npos);
		Check("so it cannot be used to bypass", VisibleRows(alice) == 1);
	}

	printf("\n-- a value left over from before it was installed can still be cleared\n");
	{
		Connection stale(db);
		stale.Query("SET VARIABLE app_user = 'alice'");
		// As if it had been set before the check was installed: the check decides, so the value is
		// stale rather than dangerous - but it reads true on a connection that is being filtered,
		// and something has to be able to correct that.
		RLSSetBypassCheck(*db.instance, nullptr);
		stale.Query("SET rls_bypass = true");
		RLSSetBypassCheck(*db.instance, ServiceAccountsBypass);
		Check("the check decides, not the leftover value", VisibleRows(stale) == 1);
		Check("switching it off is allowed", !stale.Query("SET rls_bypass = false")->HasError());
		Check("and so is resetting it", !stale.Query("RESET rls_bypass")->HasError());
		Check("so it reads what it means",
		      stale.Query("SELECT current_setting('rls_bypass')")->GetValue(0, 0).ToString() == "false");
	}

	printf("\n-- state SQL cannot reach is what decides\n");
	{
		Connection service(db);
		service.Query("SET VARIABLE app_user = 'alice'");
		Check("filtered before the application speaks for it", VisibleRows(service) == 1);
		MarkServiceAccount(service);
		Check("and unfiltered once it does", VisibleRows(service) == 2);
		Check("with no WITH CHECK either", !service.Query("INSERT INTO t VALUES (3, 'carol')")->HasError());
		Check("and free to run unoptimized", !service.Query("PRAGMA disable_optimizer")->HasError() &&
		                                         VisibleRows(service) == 3);
		service.Query("PRAGMA enable_optimizer");
		service.Query("DELETE FROM t WHERE id = 3");
	}

	printf("\n-- and it is per connection, not per database\n");
	{
		Connection alice(db);
		alice.Query("SET VARIABLE app_user = 'alice'");
		Check("another connection is unaffected", VisibleRows(alice) == 1);
		// Enforcement is the optimizer pass, so a session that turns the optimizer off is refused
		// its next read of a protected table, and the setting is put back.
		alice.Query("PRAGMA disable_optimizer");
		Check("and still cannot run unoptimized", VisibleRows(alice) == -1);
		Check("with the setting put back for it", VisibleRows(alice) == 1);
	}

	printf("\n-- putting the default back\n");
	{
		RLSSetBypassCheck(*db.instance, nullptr);
		Connection alice(db);
		alice.Query("SET VARIABLE app_user = 'alice'");
		Check("SET rls_bypass is accepted again", !alice.Query("SET rls_bypass = true")->HasError());
		Check("and decides again", VisibleRows(alice) == 2);
	}

	printf("\n%s\n", failures == 0 ? "all checks passed" : "FAILURE");
	return failures == 0 ? 0 : 1;
}
