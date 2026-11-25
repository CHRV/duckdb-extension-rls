// What another build, or plain DuckDB without the extension, can leave in a database file: the
// extension refuses to write such state itself, so sqllogictest cannot reach it. A DuckDB opened with
// load_extensions = false has no RLS at all, which is exactly that other writer.
//
//     make test_log_planting

#include "duckdb.hpp"
#include "test_util.hpp"

#include <cstdio>

using namespace duckdb;

static bool Succeeds(Connection &connection, const char *sql) {
	auto result = connection.Query(sql);
	if (result->HasError()) {
		printf("    %s\n    -> %s\n", sql, result->GetError().c_str());
		return false;
	}
	return true;
}

//! A database instance with the statically linked extension left out.
static unique_ptr<DuckDB> OpenWithoutRLS(const char *path) {
	DBConfig config;
	config.options.load_extensions = false;
	return make_uniq<DuckDB>(path, &config);
}

static string Attach(const char *path, const char *alias) {
	return string("ATTACH '") + path + "' AS " + alias;
}

int main() {
	const char *path = "duckdb_unittest_tempdir/rls_log_planting_test.db";
	RemoveDatabase(path);

	{
		DuckDB db(path);
		Connection setup(db);
		Succeeds(setup, "CREATE TABLE t (id INTEGER, owner VARCHAR)");
		Succeeds(setup, "INSERT INTO t VALUES (1, 'alice'), (2, 'bob')");
		Succeeds(setup, "CALL enable_rls('t')");
	}

	printf("\n-- a row this build does not understand still holds its sequence number\n");
	{
		auto db = OpenWithoutRLS(path);
		Connection plain(*db);
		Check("the extension is really absent", plain.Query("SELECT * FROM rls_tables()")->HasError());
		Check("a later version's row goes in",
		      Succeeds(plain, "INSERT INTO __rls.policy_log (seq, operation, schema_name, table_name, permissive, "
		                      "command, has_subquery, check_has_subquery) "
		                      "VALUES (50, 'FROM_THE_FUTURE', 'main', 't', true, 'ALL', false, false)"));
	}
	{
		DuckDB db(path);
		Connection alice(db);
		Check("the log is still read", VisibleRows(alice) == 0);
		Check("a policy is declared after it", Succeeds(alice, "CALL create_policy('own', 't', 'owner = ''alice''')"));
		Check("and is in force", VisibleRows(alice) == 1);
	}
	{
		auto db = OpenWithoutRLS(path);
		Connection plain(*db);
		auto result = plain.Query("SELECT seq FROM __rls.policy_log WHERE operation = 'ADD_POLICY'");
		Check("the new row is numbered after the unknown one",
		      !result->HasError() && result->RowCount() == 1 && result->GetValue(0, 0).GetValue<int64_t>() > 50);
	}
	{
		DuckDB db(path);
		Connection alice(db);
		Check("the reopened database replays the policy", VisibleRows(alice) == 1);
	}

	printf("\n-- a row with no sequence number is a damaged log, which fences off its own database only\n");
	{
		auto db = OpenWithoutRLS(path);
		Connection plain(*db);
		Check("a row with no sequence number goes in",
		      Succeeds(plain, "INSERT INTO __rls.policy_log (seq, operation, schema_name, table_name, permissive, "
		                      "command, has_subquery, check_has_subquery) "
		                      "VALUES (NULL, 'FROM_THE_FUTURE', 'main', 't', true, 'ALL', false, false)"));
	}
	{
		DuckDB db(nullptr);
		Connection con(db);
		Succeeds(con, Attach(path, "n").c_str());
		Check("its tables are refused", FailsWith(con, "SELECT count(*) FROM n.main.t", "no sequence number"));
		Check("a query touching nothing in it runs", Count(con, "SELECT 42") == 42);
		Check("DETACH is the way out", Succeeds(con, "DETACH n"));
		Check("and the instance carries on", Count(con, "SELECT 42") == 42);
	}

	RemoveDatabase(path);

	printf("\n-- a policy recorded by an earlier build, unqualified, keeps meaning what it meant\n");
	const char *recorded_path = "duckdb_unittest_tempdir/rls_log_planting_recorded.db";
	RemoveDatabase(recorded_path);
	{
		DuckDB db(recorded_path);
		Connection setup(db);
		Succeeds(setup, "CREATE TABLE t (id INTEGER, owner VARCHAR)");
		Succeeds(setup, "INSERT INTO t VALUES (1, 'alice'), (2, 'bob')");
		Succeeds(setup, "CREATE TABLE t2 AS SELECT * FROM t");
		Succeeds(setup, "CREATE TABLE allowed (name VARCHAR)");
		Succeeds(setup, "INSERT INTO allowed VALUES ('alice')");
		Succeeds(setup, "CALL enable_rls('t')");
		Succeeds(setup, "CALL enable_rls('t2')");
	}
	{
		auto db = OpenWithoutRLS(recorded_path);
		Connection plain(*db);
		Check("policies written the way an earlier build wrote them go in",
		      Succeeds(plain, "INSERT INTO __rls.policy_log (seq, operation, schema_name, table_name, policy_name, "
		                      "using_expression, permissive, command, has_subquery, check_has_subquery) VALUES "
		                      "(1000, 'ADD_POLICY', 'main', 't', 'own', 'lower(owner) = ''alice''', true, 'ALL', "
		                      "false, false), "
		                      "(1001, 'ADD_POLICY', 'main', 't2', 'listed', 'owner IN (SELECT name FROM allowed)', "
		                      "true, 'ALL', true, false)"));
	}
	{
		DuckDB db(recorded_path);
		Connection con(db);
		Check("they are in force", VisibleRows(con) == 1 && Count(con, "SELECT count(*) FROM t2") == 1);
		Succeeds(con, "CREATE MACRO lower(x) AS 'alice'");
		Check("a macro created since does not take the built-in's place", VisibleRows(con) == 1);
		Succeeds(con, "CREATE TEMP TABLE allowed (name VARCHAR)");
		Succeeds(con, "INSERT INTO temp.allowed VALUES ('bob')");
		Check("nor does a temporary table", Count(con, "SELECT count(*) FROM t2 WHERE owner = 'bob'") == 0);
		Succeeds(con, "CREATE SCHEMA s");
		Succeeds(con, "CREATE TABLE s.allowed AS SELECT 'bob' AS name");
		Succeeds(con, "SET search_path = 's,main'");
		Check("nor the connection's search_path", Count(con, "SELECT count(*) FROM main.t2 WHERE owner = 'bob'") == 0);
	}
	RemoveDatabase(recorded_path);

	// Whatever sits where the log goes, the damage stays inside that database.
	const char *view_path = "duckdb_unittest_tempdir/rls_log_planting_view.db";
	const char *table_path = "duckdb_unittest_tempdir/rls_log_planting_table.db";
	RemoveDatabase(view_path);
	RemoveDatabase(table_path);
	{
		auto db = OpenWithoutRLS(nullptr);
		Connection plain(*db);
		Succeeds(plain, Attach(view_path, "v").c_str());
		Succeeds(plain, "CREATE TABLE v.main.t (id INTEGER, owner VARCHAR)");
		Succeeds(plain, "INSERT INTO v.main.t VALUES (1, 'alice'), (2, 'bob')");
		Succeeds(plain, "CREATE SCHEMA v.__rls");
		Succeeds(plain, "CREATE VIEW v.__rls.policy_log AS SELECT 1 AS x");
		Succeeds(plain, Attach(table_path, "w").c_str());
		Succeeds(plain, "CREATE TABLE w.main.t (id INTEGER)");
		Succeeds(plain, "INSERT INTO w.main.t VALUES (1)");
		Succeeds(plain, "CREATE SCHEMA w.__rls");
		Succeeds(plain, "CREATE TABLE w.__rls.policy_log (x INTEGER)");
	}

	printf("\n-- a view where the log goes reads as no policies, and refuses declaring one\n");
	{
		DuckDB db(nullptr);
		Connection con(db);
		Succeeds(con, Attach(view_path, "v").c_str());
		Succeeds(con, Attach(table_path, "w").c_str());
		Check("a query touching neither database runs", Count(con, "SELECT 42") == 42);
		Check("the view's database reads as unprotected", Count(con, "SELECT count(*) FROM v.main.t") == 2);
		Check("declaring a policy there is refused",
		      FailsWith(con, "CALL enable_rls('v.main.t')", "is a view, not the row-level security policy log"));
		Succeeds(con, "DROP VIEW v.__rls.policy_log");
		Check("once the view is gone, a policy is declared",
		      Succeeds(con, "CALL enable_rls('v.main.t')") &&
		          Succeeds(con, "CALL create_policy('own', 'v.main.t', 'owner = ''alice''')"));
		Succeeds(con, "DETACH v");
		Succeeds(con, Attach(view_path, "v").c_str());
		Check("and survives a reattach", Count(con, "SELECT count(*) FROM v.main.t") == 1);

		printf("\n-- a table this build cannot read fences off its own database only\n");
		Check("reading it is refused", FailsWith(con, "SELECT count(*) FROM w.main.t", "this build cannot read it"));
		Check("declaring a policy is refused",
		      FailsWith(con, "CALL enable_rls('w.main.t')", "this build cannot read it"));
		Succeeds(con, "SET rls_bypass = true");
		Check("a bypassing connection is refused too",
		      FailsWith(con, "SELECT count(*) FROM w.main.t", "this build cannot read it"));
		Succeeds(con, "SET rls_bypass = false");
		Check("the other database is unaffected", Count(con, "SELECT count(*) FROM v.main.t") == 1);
		Check("DETACH is the way out", Succeeds(con, "DETACH w"));
		Check("and the instance carries on", Count(con, "SELECT 42") == 42);
	}
	RemoveDatabase(view_path);
	RemoveDatabase(table_path);

	printf("\n%s\n", failures == 0 ? "all checks passed" : "FAILURE");
	return failures == 0 ? 0 : 1;
}
