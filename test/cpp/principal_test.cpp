// The principal seam is a C++ entry point with no SQL spelling - that is its whole guarantee - so
// sqllogictest cannot reach it and test/sql/principal.test can only cover what surrounds it. This
// covers the seam itself, by doing what an embedding application does.
//
//     make test_principal
//
// It is a standalone program rather than a case in the unittest binary because the extension
// CI-tools build passes ENABLE_UNITTEST_CPP_TESTS=FALSE.

#include "duckdb.hpp"
#include "rls/principal.hpp"

#include <cstdio>
#include <cstdlib>
#include <string>

using namespace duckdb;

static int failures = 0;

static void Check(bool condition, const std::string &what) {
	printf("%-58s %s\n", what.c_str(), condition ? "ok" : "FAILED");
	if (!condition) {
		failures++;
	}
}

//! The single value a scalar query returns, or "<error>" when it failed.
static std::string Scalar(Connection &connection, const std::string &sql) {
	auto result = connection.Query(sql);
	if (result->HasError() || result->RowCount() == 0) {
		return "<error>";
	}
	auto value = result->GetValue(0, 0);
	return value.IsNull() ? "NULL" : value.ToString();
}

static bool Refused(Connection &connection, const std::string &sql) {
	return connection.Query(sql)->HasError();
}

int main() {
	DuckDB db(nullptr);

	Connection setup(db);
	setup.Query("CREATE TABLE t (id INTEGER, owner VARCHAR)");
	setup.Query("INSERT INTO t VALUES (1, 'alice'), (2, 'bob')");
	setup.Query("CALL enable_rls('t')");
	setup.Query("CALL create_policy('p', 't', 'owner = rls_current_user()')");

	RLSSeal(*db.instance);

	// A connection nobody spoke for is nobody, in every one of the three respects.
	printf("\n-- sealed, no principal bound\n");
	Connection anonymous(db);
	Check(Scalar(anonymous, "SELECT rls_current_user()") == "NULL", "has no identity");
	Check(Scalar(anonymous, "SELECT count(*) FROM t") == "0", "sees no rows");
	Check(Refused(anonymous, "CALL disable_rls('t')"), "may not administer");
	Check(Refused(anonymous, "SELECT * FROM rls_policies()"), "may not inspect");
	Check(Refused(anonymous, "SET rls_user = 'alice'"), "may not set rls_user");

	// An identity and nothing else: filtered like anyone, and unable to touch the rules.
	printf("\n-- principal with an identity only\n");
	Connection alice(db);
	RLSBindPrincipal(*alice.context, RLSPrincipal {"alice", false, false});
	Check(Scalar(alice, "SELECT rls_current_user()") == "alice", "runs as alice");
	Check(Scalar(alice, "SELECT count(*) FROM t") == "1", "sees only its own row");
	Check(Refused(alice, "SET rls_user = 'bob'"), "may not re-choose its identity");
	Check(Refused(alice, "CALL drop_policy('p', 't')"), "may not administer");
	Check(Refused(alice, "SELECT * FROM rls_policies()"), "may not inspect");

	// Administering is not bypassing: the admin is still filtered like anyone else.
	printf("\n-- principal that may administer\n");
	Connection admin(db);
	RLSBindPrincipal(*admin.context, RLSPrincipal {"admin", true, false});
	Check(Scalar(admin, "SELECT count(*) FROM t") == "0", "is still filtered");
	Check(Scalar(admin, "SELECT count(*) FROM rls_policies()") == "1", "may inspect");
	Check(!Refused(admin, "CALL create_policy('scratch', 't', 'false')"), "may administer");
	Check(!Refused(admin, "CALL drop_policy('scratch', 't')"), "may drop what it added");

	// Bypassing is not administering: it reads and writes everything, and still cannot touch the
	// rules - which is what a backup or a migration needs and no more.
	printf("\n-- principal that may bypass\n");
	Connection backup(db);
	RLSBindPrincipal(*backup.context, RLSPrincipal {"backup", false, true});
	Check(Scalar(backup, "SELECT count(*) FROM t") == "2", "reads every row");
	Check(!Refused(backup, "INSERT INTO t VALUES (3, 'carol')"), "writes with no WITH CHECK");
	Check(Scalar(backup, "SELECT count(*) FROM t") == "3", "sees what it wrote");
	Check(!Refused(backup, "PRAGMA disable_optimizer"), "may run unoptimized");
	Check(Refused(backup, "CALL drop_policy('p', 't')"), "may still not administer");
	Check(Scalar(alice, "SELECT count(*) FROM t") == "1", "and alice is unaffected");

	// Releasing a principal has to release the capabilities with it, or a pooled connection carries
	// one session's reach into the next. The optimizer guard refusing here is the proof: this
	// connection turned the optimizer off while it could bypass, and no longer may.
	printf("\n-- principal released, as a pool would on check-in\n");
	RLSClearPrincipal(*backup.context);
	Check(Refused(backup, "SELECT rls_current_user()"), "loses the right to run unoptimized");
	backup.Query("PRAGMA enable_optimizer");
	Check(Scalar(backup, "SELECT rls_current_user()") == "NULL", "loses its identity");
	Check(Scalar(backup, "SELECT count(*) FROM t") == "0", "loses its bypass");
	Check(Refused(backup, "CALL drop_policy('p', 't')"), "loses nothing it did not have");

	// An identity that is not an identity is a caller bug, and surfaces as one.
	printf("\n-- rejected bindings\n");
	Connection empty(db);
	bool threw = false;
	try {
		RLSBindPrincipal(*empty.context, RLSPrincipal {"", true, true});
	} catch (const std::exception &) {
		threw = true;
	}
	Check(threw, "an empty identity is refused");

	printf("\n%s\n", failures == 0 ? "all checks passed" : "FAILURES");
	return failures == 0 ? 0 : 1;
}
