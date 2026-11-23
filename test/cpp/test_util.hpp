// What the standalone test programs share: a running failure count, the line each check prints, and
// the row count a connection sees in `t`.
#pragma once

#include "duckdb.hpp"

#include <cstdio>

inline int failures = 0;

inline void Check(const char *what, bool ok) {
	printf("%-58s %s\n", what, ok ? "ok" : "FAILED");
	if (!ok) {
		failures++;
	}
}

inline int64_t VisibleRows(duckdb::Connection &connection) {
	auto result = connection.Query("SELECT count(*) FROM t");
	if (result->HasError()) {
		return -1;
	}
	return result->GetValue(0, 0).GetValue<int64_t>();
}
