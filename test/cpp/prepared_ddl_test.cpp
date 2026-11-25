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

	printf("\n%s\n", failures == 0 ? "all checks passed" : "FAILURE");
	return failures == 0 ? 0 : 1;
}
