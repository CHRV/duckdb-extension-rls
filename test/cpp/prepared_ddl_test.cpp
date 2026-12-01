// A DROP, ALTER or CREATE prepared through the API before a policy existed, executed after one was
// created. SQL's PREPARE does not take an ALTER, so sqllogictest cannot reach this. The checks a
// policy's dependencies get, and the renames its policies follow, are worked out when the statement
// is planned; executing it has to plan it again, bypassing connection included.
//
//     make test_prepared_ddl

#include "duckdb.hpp"
#include "test_util.hpp"

#include <cstdio>

using namespace duckdb;

static bool Runs(Connection &connection, const char *sql) {
	auto result = connection.Query(sql);
	if (result->HasError()) {
		printf("    %s\n    -> %s\n", sql, result->GetError().c_str());
		return false;
	}
	return true;
}

static bool ExecuteFailsWith(PreparedStatement &prepared, const char *expected) {
	auto result = prepared.Execute();
	if (!result->HasError()) {
		printf("    -> succeeded\n");
		return false;
	}
	if (result->GetError().find(expected) == string::npos) {
		printf("    -> %s\n", result->GetError().c_str());
		return false;
	}
	return true;
}

int main() {
	DuckDB db(nullptr);
	Connection con(db);
	Runs(con, "CREATE TABLE t (id INTEGER, owner VARCHAR)");
	Runs(con, "INSERT INTO t VALUES (1, 'alice'), (2, 'bob')");
	Runs(con, "CREATE TABLE acl (member VARCHAR)");
	Runs(con, "INSERT INTO acl VALUES ('alice')");

	printf("\n-- prepared before any policy existed, by a bypassing connection\n");
	{
		Runs(con, "SET rls_bypass = true");
		auto drop = con.Prepare("DROP TABLE acl");
		auto rename = con.Prepare("ALTER TABLE t RENAME TO t2");
		auto never = con.Prepare("ALTER TABLE t RENAME TO t3");
		Check("the statements prepare", !drop->HasError() && !rename->HasError() && !never->HasError());

		Runs(con, "SET rls_bypass = false");
		Runs(con, "CALL enable_rls('t')");
		Runs(con, "CALL create_policy('member', 't', 'owner IN (SELECT member FROM acl)')");
		Runs(con, "SET rls_bypass = true");

		Check("the DROP of what the policy reads is refused",
		      ExecuteFailsWith(*drop, "policy \"member\" on table memory.main.t depends on it"));
		Check("the rename carries the policy across", !rename->Execute()->HasError());
		Runs(con, "SET rls_bypass = false");
		Check("the renamed table is filtered", Count(con, "SELECT count(*) FROM t2") == 1);
		Check("and the old name is not listed",
		      Count(con, "SELECT count(*) FROM rls_tables() WHERE table_name = 't'") == 0);
		Check("a rename prepared and never executed moved nothing",
		      Count(con, "SELECT count(*) FROM rls_tables() WHERE table_name = 't3'") == 0);
	}

	printf("\n-- a DROP and a replace of a protected table, prepared before it was protected\n");
	{
		Runs(con, "SET rls_bypass = false");
		Runs(con, "CREATE TABLE u (id INTEGER, owner VARCHAR)");
		Runs(con, "INSERT INTO u VALUES (1, 'alice'), (2, 'bob')");
		auto drop = con.Prepare("DROP TABLE u");
		auto replace = con.Prepare("CREATE OR REPLACE TABLE u AS SELECT 3 AS id, 'bob' AS owner");
		Check("the statements prepare", !drop->HasError() && !replace->HasError());
		Runs(con, "CALL enable_rls('u')");
		Runs(con, "CALL create_policy('own', 'u', 'owner = ''alice''')");
		Check("replacing it is refused", ExecuteFailsWith(*replace, "Cannot replace table memory.main.u"));
		Check("the DROP drops its policies",
		      !drop->Execute()->HasError() &&
		          Count(con, "SELECT count(*) FROM rls_policies() WHERE table_name = 'u'") == 0);
		Runs(con, "CREATE TABLE u AS SELECT 3 AS id, 'bob' AS owner");
		Check("a table created under the name again is unprotected", Count(con, "SELECT count(*) FROM u") == 1);
	}

	printf("\n-- an INSERT prepared while nothing is protected, run in a transaction still open\n");
	{
		// A database of its own: with nothing protected anywhere, the execution is not planned again.
		DuckDB fresh(nullptr);
		Connection admin(fresh);
		Connection writer(fresh);
		Runs(admin, "CREATE TABLE v (owner VARCHAR)");
		auto insert = writer.Prepare("INSERT INTO v VALUES ('bob')");
		Check("the INSERT prepares", !insert->HasError());
		Runs(writer, "BEGIN");
		Check("it runs", !insert->Execute()->HasError());
		Check("enabling row-level security meanwhile is refused",
		      FailsWith(admin, "CALL enable_rls('v')", "Transaction conflict"));
		Runs(writer, "COMMIT");
		Check("and goes through once the write has committed", Runs(admin, "CALL enable_rls('v')"));
		Check("the next run is planned again, and refused by a table with no policy", insert->Execute()->HasError());
	}

	printf("\n%s\n", failures == 0 ? "all checks passed" : "FAILURE");
	return failures == 0 ? 0 : 1;
}
