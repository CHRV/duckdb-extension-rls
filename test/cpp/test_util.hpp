// What the standalone test programs share: a running failure count, the line each check prints, and
// a few ways of running a statement and looking at what came back.
#pragma once

#include "duckdb.hpp"

#include <cstdio>
#include <string>

inline int failures = 0;

inline void Check(const char *what, bool ok) {
	printf("%-58s %s\n", what, ok ? "ok" : "FAILED");
	if (!ok) {
		failures++;
	}
}

//! The single number a query returns, or -1 when it fails.
inline int64_t Count(duckdb::Connection &connection, const std::string &sql) {
	auto result = connection.Query(sql);
	if (result->HasError()) {
		printf("    %s\n    -> %s\n", sql.c_str(), result->GetError().c_str());
		return -1;
	}
	return result->GetValue(0, 0).GetValue<int64_t>();
}

//! The row count a connection sees in `t`.
inline int64_t VisibleRows(duckdb::Connection &connection) {
	return Count(connection, "SELECT count(*) FROM t");
}

//! Whether the statement fails with an error containing `expected`.
inline bool FailsWith(duckdb::Connection &connection, const std::string &sql, const char *expected) {
	auto result = connection.Query(sql);
	if (!result->HasError()) {
		printf("    %s\n    -> succeeded\n", sql.c_str());
		return false;
	}
	if (result->GetError().find(expected) == std::string::npos) {
		printf("    %s\n    -> %s\n", sql.c_str(), result->GetError().c_str());
		return false;
	}
	return true;
}

//! Removes a database file and its write-ahead log.
inline void RemoveDatabase(const char *path) {
	std::remove(path);
	std::remove((std::string(path) + ".wal").c_str());
}
