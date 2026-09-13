// Enforcement is an optimizer pass, so switching the optimizer off switches it off. QueryBegin
// refuses a query that starts that way, but `disabled_optimizers` is a DBConfig setting - shared by
// every connection - and a check at query start is a precondition, not an invariant: another
// connection can switch extension optimizers off in the window between that check and this
// statement being optimized. Nothing about that connection needs to be privileged: the setting is
// plain DuckDB, reachable by anyone who can send SQL.
//
//     make test_race
//
// Before the post-hoc check in OnFinalizePrepare this leaked roughly a quarter of all queries.

#include "duckdb.hpp"

#include <atomic>
#include <cstdio>
#include <thread>

using namespace duckdb;

static constexpr int64_t TOTAL_ROWS = 20000;
static constexpr int64_t ALICE_ROWS = TOTAL_ROWS / 2;
static constexpr int QUERIES = 4000;

int main() {
	DuckDB db(nullptr);

	Connection setup(db);
	setup.Query("CREATE TABLE t (id INTEGER, owner VARCHAR)");
	setup.Query("INSERT INTO t SELECT i, CASE WHEN i % 2 = 0 THEN 'alice' ELSE 'bob' END FROM range(20000) s(i)");
	setup.Query("CALL enable_rls('t')");
	setup.Query("CALL create_policy('p', 't', 'owner = getvariable(''app_user'')')");

	// The policy reads this, and it has to be in place before the attacker starts: while extension
	// optimizers are off, the guard refuses every statement this connection sends, this one
	// included.
	Connection alice(db);
	alice.Query("SET VARIABLE app_user = 'alice'");

	std::atomic<bool> stop {false};
	std::atomic<int> leaked {0}, filtered {0}, refused {0};

	// An ordinary connection that never asks to bypass anything: all it does is switch extension
	// optimizers off database-wide, which needs no privilege at all - the setting is plain DuckDB.
	std::thread attacker([&]() {
		Connection attack(db);
		while (!stop) {
			attack.Query("SET GLOBAL disabled_optimizers='extension'");
		}
	});

	std::thread victim([&]() {
		for (int i = 0; i < QUERIES; i++) {
			auto result = alice.Query("SELECT count(*) FROM t");
			if (result->HasError()) {
				// Refusing is the correct outcome: the query would have run unenforced.
				refused++;
				continue;
			}
			auto rows = result->GetValue(0, 0).GetValue<int64_t>();
			if (rows == ALICE_ROWS) {
				filtered++;
			} else {
				if (leaked++ == 0) {
					printf("  LEAK: %lld rows returned, expected %lld\n", (long long)rows, (long long)ALICE_ROWS);
				}
			}
		}
		stop = true;
	});

	victim.join();
	attacker.join();

	printf("filtered correctly : %d\n", filtered.load());
	printf("refused            : %d\n", refused.load());
	printf("leaked             : %d\n", leaked.load());
	// Both outcomes are correct; what must never happen is a query coming back unfiltered. The run
	// is only meaningful if the attacker actually won the race sometimes, which the refusals show.
	bool meaningful = refused > 0;
	if (!meaningful) {
		printf("\nINCONCLUSIVE: the attacker never won the race, so nothing was exercised\n");
		return 1;
	}
	printf("\n%s\n", leaked == 0 ? "no query ran unenforced" : "FAILURE");
	return leaked == 0 ? 0 : 1;
}
