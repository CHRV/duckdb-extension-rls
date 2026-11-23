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
//! refused from then on rather than silently ignored. `nullptr` means "go back to the default";
//! any other function pointer - RLSBypassFromSetting passed explicitly included - means "this is
//! the answer from now on", and the setting is refused either way once one has been installed.
//! Read the setting from the check if it should still count.
void RLSSetBypassCheck(DatabaseInstance &db, rls_bypass_check_t check);

//! Whether this database still answers with the default check rather than one installed by the
//! embedder. Answered by whether a check was installed at all, never by comparing function
//! pointers: identical-code folding (--icf=all, /OPT:ICF) is allowed to give two distinct functions
//! the same address, so an embedder's check that happened to compile to the same instructions as
//! RLSBypassFromSetting could otherwise read back as "no check installed".
bool RLSBypassCheckIsDefault(ClientContext &context);

//! Asks the question. The only caller that matters is the enforcement pass.
bool RLSMayBypass(ClientContext &context);

//! Clears this connection's own rls_bypass value, if it ever set one. Called from QueryBegin when
//! the database's bypass check has changed - installed, removed or swapped for another - since this
//! connection last asked, because a value it set for itself before that point may no longer mean
//! what it meant, in either direction: a leftover `true` would grant bypass under a check that
//! reads the setting, and a leftover `false` would deny it under one that used to ignore the
//! setting and no longer does. Goes around the public setter on purpose - `context.config` and
//! `LocalUserSettings::ClearSetting` are both public, and clearing the slot directly is what avoids
//! calling back into RLSBypassSettingCallback, which refuses every SET and RESET of this setting
//! once a check is installed and would refuse this too.
void RLSForgetSessionBypassSetting(ClientContext &context);

} // namespace duckdb
