#pragma once

namespace duckdb {
class ClientContext;

//! Name of the setting that switches enforcement off for a connection.
extern const char *const RLS_BYPASS_SETTING;

//! Whether this connection reads and writes every protected table with no filter and no WITH CHECK
//! - what a backup, a restore or a migration needs.
//!
//! This is the whole of the extension's authority surface, and it is deliberately a plain DuckDB
//! setting: `SET rls_bypass = true` for one connection, `SET GLOBAL rls_bypass = true` for the
//! database, false unless asked for. Everything else the extension does - which filter goes on
//! which scan, how permissive and restrictive policies combine, what a WITH CHECK is evaluated
//! against - is mechanism, and is not configurable: it is the thing being guaranteed.
//!
//! There is no notion of a user, a role or a grant here, and none is planned. A policy that wants
//! to know who is asking reads that from wherever the embedding application put it - a DuckDB
//! variable, a function of its own - and this extension neither supplies it nor inspects it.
bool RLSMayBypass(ClientContext &context);

} // namespace duckdb
