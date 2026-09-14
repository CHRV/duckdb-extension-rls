// A ClientContextState only gets QueryBegin called on it if it was already registered when the
// query began, and the extension registers RLSTransactionState from an OnConnectionOpened callback
// - which only reaches a connection opened after ExtensionCallback::Register runs. A client has to
// already hold an open connection in order to have issued LOAD rls, and an embedding application may
// have others open besides: none of them ever received OnConnectionOpened, so without the fix their
// very next statement would run with no RLS state registered, no QueryBegin, and therefore no replay
// of a policy log that lives on disk - the table it protects comes back unfiltered for that one
// statement. This program links the extension statically, so there is no LOAD to run and no callback
// to miss in the first place; registered_state->Remove(...) puts a connection into exactly the state
// that hole leaves one in, which is the faithful way to reach it from here.
//
//     make test_first_query
//
// The policy below does not read session state on purpose: setting a session variable is itself a
// query, and issuing one before the query under test would let its own trip through the optimizer
// register the very state whose absence this test is trying to reach, closing the window before the
// query that is supposed to expose it. On the code before this fix, the first query below prints 2
// (unfiltered) and the second prints 1 (filtered, because by then the optimizer's unconditional
// RLSTransactionState::Get call - a side effect of the first query - left state registered for
// ClientContext to call QueryBegin on normally). Both must print 1 after the fix.

#include "duckdb.hpp"
#include "rls/policy_transaction.hpp"

#include <cstdio>
#include <cstdlib>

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

int main() {
	// A file, not an in-memory database: the point of the bug is a policy that lives on disk and has
	// to be replayed on open, which QueryBegin only does when it is actually called.
	const char *path = "duckdb_unittest_tempdir/rls_first_query_test.db";
	std::remove(path);

	{
		DuckDB db(path);
		Connection setup(db);
		setup.Query("CREATE TABLE t (id INTEGER, owner VARCHAR)");
		setup.Query("INSERT INTO t VALUES (1, 'alice'), (2, 'bob')");
		setup.Query("CALL enable_rls('t')");
		setup.Query("CALL create_policy('own', 't', 'owner = ''alice''')");
	}

	printf("\n-- reopening finds the policy on disk, but not yet replayed into this connection\n");
	{
		DuckDB db(path);
		Connection alice(db);
		// This is the state an already-open connection is in when the extension is loaded into it:
		// open, with no RLS state registered, so ClientContext has nothing to call QueryBegin on for
		// this connection's next statement. Removed before any query runs on this connection, since
		// a query is what would otherwise recreate and register the state as a side effect.
		alice.context->registered_state->Remove(RLSTransactionState::REGISTERED_NAME);

		auto first = VisibleRows(alice);
		Check("first query on the reopened table is already filtered", first == 1);
		auto second = VisibleRows(alice);
		Check("second query is filtered too", second == 1);
	}

	printf("\n-- the load-time loop backfills state onto a connection already open\n");
	{
		DuckDB db(path);
		Connection already_open(db);
		// Simulate the moment LoadInternal's ConnectionManager loop runs: nothing has queried this
		// connection yet, so if registration only ever happened via OnConnectionOpened, there would
		// be no state here to find.
		already_open.context->registered_state->Remove(RLSTransactionState::REGISTERED_NAME);
		RLSTransactionState::Get(*already_open.context);
		auto state = already_open.context->registered_state->Get<RLSTransactionState>(
		    RLSTransactionState::REGISTERED_NAME);
		Check("the connection has RLS state after the loop runs on it", state != nullptr);
	}

	std::remove(path);

	printf("\n%s\n", failures == 0 ? "all checks passed" : "FAILURE");
	return failures == 0 ? 0 : 1;
}
