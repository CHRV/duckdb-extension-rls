#pragma once

namespace duckdb {
class ClientContext;
class DatabaseInstance;

//! Name of the setting the default check reads.
extern const char *const RLS_BYPASS_SETTING;

//! The one question enforcement asks about authority: may this connection read and write every
//! protected table with no filter and no WITH CHECK - what a backup, a restore or a migration
//! needs. Everything else the extension does - which filter goes on which scan, how permissive and
//! restrictive policies combine, what a WITH CHECK is evaluated against - is mechanism, and is not
//! configurable: it is the thing being guaranteed.
//!
//! There is no notion of a user, a role or a grant here, and none is planned. A policy that wants
//! to know who is asking reads that from wherever the embedding application put it; this extension
//! neither supplies it nor inspects it.
using rls_bypass_check_t = bool (*)(ClientContext &context);

//! The answer a database gives until it is told otherwise: the rls_bypass setting, session value
//! first and global value second, false when it is unset.
bool RLSBypassFromSetting(ClientContext &context);

//! Replaces the answer with one of the embedder's own - which is the point of the seam: a check
//! written in C++ can read state that SQL cannot write, where the setting is reachable by anything
//! that can send a query.
//!
//! Reachable from C++ alone, so a client that can only send SQL cannot install or remove one.
//! Install it while the database is being set up, before connections start serving queries: the
//! pointer is read on every query and swapping it under a running one gives that query whichever
//! answer it happened to read.
//!
//! Replacing rather than combining: the installed check is the whole answer, and SET rls_bypass is
//! refused from then on rather than silently ignored. Read the setting from the check if it should
//! still count.
void RLSSetBypassCheck(DatabaseInstance &db, rls_bypass_check_t check);

//! Whether this database still answers with RLSBypassFromSetting.
bool RLSBypassCheckIsDefault(ClientContext &context);

//! Asks the question. The only caller that matters is the optimizer pass.
bool RLSMayBypass(ClientContext &context);

} // namespace duckdb
