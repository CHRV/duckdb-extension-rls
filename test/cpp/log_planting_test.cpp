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

//! Whether the statement fails with an error containing `expected`.
static bool FailsWith(Connection &connection, const string &sql, const char *expected) {
	auto result = connection.Query(sql);
	if (!result->HasError()) {
		printf("    %s\n    -> succeeded\n", sql.c_str());
		return false;
	}
	if (result->GetError().find(expected) == string::npos) {
		printf("    %s\n    -> %s\n", sql.c_str(), result->GetError().c_str());
		return false;
	}
	return true;
}

static int64_t Count(Connection &connection, const string &sql) {
	auto result = connection.Query(sql);
	if (result->HasError()) {
		printf("    %s\n    -> %s\n", sql.c_str(), result->GetError().c_str());
		return -1;
	}
	return result->GetValue(0, 0).GetValue<int64_t>();
}

static string Attach(const char *path, const char *alias) {
	return string("ATTACH '") + path + "' AS " + alias;
}

static void RemoveDatabase(const char *path) {
	std::remove(path);
	std::remove((string(path) + ".wal").c_str());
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
