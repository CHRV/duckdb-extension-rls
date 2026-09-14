// Two transactions each validate a policy change against their own snapshot of the store, so both
// can pass a uniqueness check only one of them can keep - see RLSPolicyStore::TryBeginPolicyChange.
// sqllogictest has no way to hold two transactions open across two connections at the same time, so
// this builds and runs as a standalone program against the release library instead. No threads are
// needed: DuckDB's C++ API lets one thread hold statements open on several connections at once, the
// same way two separate client processes would, which is all "two transactions in flight" requires.
//
//     make test_policy_race

#include "duckdb.hpp"

#include <cstdio>

using namespace duckdb;

static int failures = 0;

static void Check(const char *what, bool ok) {
	printf("%-58s %s\n", what, ok ? "ok" : "FAILED");
	if (!ok) {
		failures++;
	}
}

template <class RESULT>
static bool ErrorMentions(unique_ptr<RESULT> &result, const char *needle) {
	return result->HasError() && result->GetError().find(needle) != string::npos;
}

int main() {
	DuckDB db(nullptr);

	Connection setup(db);
	setup.Query("CREATE TABLE t (id INTEGER, owner VARCHAR)");
	setup.Query("INSERT INTO t VALUES (1, 'alice'), (2, 'bob')");
	setup.Query("CALL enable_rls('t')");

	printf("\n-- two transactions cannot both pass a check only one of them can keep\n");
	{
		Connection a(db), b(db);
		a.Query("BEGIN");
		Check("A's policy change is accepted",
		      !a.Query("CALL create_policy('p', 't', 'owner = ''alice''')")->HasError());

		b.Query("BEGIN");
		auto refused = b.Query("CALL create_policy('p', 't', 'true')");
		Check("B's concurrent policy change is refused instead of queued", refused->HasError());
		Check("and the error names what is going on", ErrorMentions(refused, "serialis"));
		// The failed CALL leaves B's transaction unable to do anything but end it, the same way any
		// other statement error inside an explicit transaction does in this codebase.
		Check("B's transaction can still be rolled back", !b.Query("ROLLBACK")->HasError());

		Check("A commits with nothing having contended for its policy", !a.Query("COMMIT")->HasError());

		auto surviving = setup.Query("SELECT using_expression FROM rls_policies() WHERE policy_name = 'p'");
		Check("the surviving policy is A's, not B's",
		      !surviving->HasError() && surviving->GetValue(0, 0).ToString() == "owner = 'alice'");

		auto rows = setup.Query("SELECT count(*) FROM t");
		Check("and the table is actually filtered by it",
		      !rows->HasError() && rows->GetValue(0, 0).GetValue<int64_t>() == 1);
	}

	printf("\n-- once the winner has committed, a retry sees the truth instead of overwriting it\n");
	{
		Connection b(db);
		auto retried = b.Query("CALL create_policy('p', 't', 'true')");
		Check("B's retry is an honest duplicate-name error", retried->HasError());
		Check("naming the policy that already exists", ErrorMentions(retried, "already exists"));
	}

	printf("\n-- the lock is released by ROLLBACK, not only by COMMIT\n");
	{
		Connection c(db), d(db);
		c.Query("BEGIN");
		Check("C takes the lock with a policy change of its own",
		      !c.Query("CALL create_policy('q', 't', 'true')")->HasError());

		d.Query("BEGIN");
		auto blocked = d.Query("CALL create_policy('r', 't', 'true')");
		Check("D is refused while C still holds the lock", blocked->HasError());
		Check("for the same reason as before", ErrorMentions(blocked, "serialis"));
		d.Query("ROLLBACK");

		Check("C rolls back instead of committing", !c.Query("ROLLBACK")->HasError());

		d.Query("BEGIN");
		Check("D can now proceed: C's rollback let go of the lock",
		      !d.Query("CALL create_policy('r', 't', 'true')")->HasError());
		Check("and D commits normally", !d.Query("COMMIT")->HasError());
	}

	printf("\n-- a transaction that never touches a policy never takes the lock\n");
	{
		Connection e(db), f(db);
		e.Query("BEGIN");
		Check("E only reads, inside its own open transaction",
		      !e.Query("SELECT count(*) FROM t")->HasError());

		f.Query("BEGIN");
		Check("F can still push a policy change: E was never a contender for the lock",
		      !f.Query("CALL create_policy('s', 't', 'true')")->HasError());
		f.Query("ROLLBACK");
		e.Query("ROLLBACK");
	}

	printf("\n%s\n", failures == 0 ? "all checks passed" : "FAILURE");
	return failures == 0 ? 0 : 1;
}
