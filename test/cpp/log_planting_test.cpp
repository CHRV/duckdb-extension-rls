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

	RemoveDatabase(path);

	printf("\n%s\n", failures == 0 ? "all checks passed" : "FAILURE");
	return failures == 0 ? 0 : 1;
}
