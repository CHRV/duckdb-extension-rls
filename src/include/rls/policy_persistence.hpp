#pragma once

#include "duckdb/common/unordered_set.hpp"
#include "rls/policy_store.hpp"

namespace duckdb {

//! Where the operation log lives: one table, in the database whose own tables it protects, so that
//! policies travel with the file they govern and an attached database carries its own.
constexpr const char *RLS_LOG_SCHEMA = "__rls";
constexpr const char *RLS_LOG_TABLE = "policy_log";

//! True when the key names the operation log itself. Enforcement reports that table as protected
//! with no policy at all, which is deny-by-default: SQL reads no row of it and writes none. The
//! extension's own reads and writes go through the storage layer directly and are unaffected.
bool RLSIsPolicyLog(const RLSTableKey &key);
bool RLSIsPolicyLog(const string &schema, const string &table);
//! True when `schema` is the one the operation log lives in.
bool RLSIsPolicyLogSchema(const string &schema);

//! Appends `op` to the log of the database it touches, creating schema and table on first use. Runs
//! inside the caller's transaction, so the persisted copy commits and rolls back with the in-memory
//! one rather than needing a second commit protocol. A database that cannot hold a log -
//! in-memory, read-only, or not DuckDB's own storage - is skipped, and RLSDatabasePersists reports
//! that rather than leaving the caller to guess.
void RLSPersistOperation(ClientContext &context, const RLSOperation &op);

//! The databases one connection has already seen loaded, by catalog oid, so that the walk below is
//! work only when a database has been attached since. An oid is never handed out again, so a
//! detached database's entry is never consulted again either.
struct RLSCatalogMemo {
	unordered_set<idx_t> loaded;
};

//! Replays the log of every attached database this instance has not read yet. Called at the start
//! of every query, before anything asks whether a table is protected, so that policies declared
//! before the database was last closed are in force for the first statement that touches it. Also
//! forgets the policies of a database that has been detached since.
void RLSLoadPersistedPolicies(ClientContext &context, RLSCatalogMemo &memo);
//! The same for one database, for a table whose database was attached, by another connection, after
//! the current query began: its policies are read before the table is, not at the next query.
void RLSLoadDatabase(ClientContext &context, idx_t catalog_oid, RLSCatalogMemo &memo);

//! Whether a policy change on this database is written down. False for an in-memory database, whose
//! policies outlive nothing anyway, and for one attached read-only, whose policies are forgotten
//! when it closes. Reported by rls_tables() so that the difference is visible rather than silent.
bool RLSDatabasePersists(AttachedDatabase &attached);

} // namespace duckdb
