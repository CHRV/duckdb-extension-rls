#pragma once

#include "duckdb/common/string.hpp"
#include "duckdb/main/client_context_state.hpp"

namespace duckdb {
class DatabaseInstance;

//! Who a connection runs as, and what it is allowed to do to row-level security itself.
//!
//! This is the whole of the extension's authority surface. Everything else it does - which filter
//! goes on which scan, how permissive and restrictive policies combine, what a WITH CHECK is
//! evaluated against - is mechanism, and is deliberately not pluggable: it is the thing being
//! guaranteed. Authentication, roles and grants are not here and are not planned; the embedder
//! decides all three fields and this extension enforces against them.
struct RLSPrincipal {
	//! What rls_current_user() returns. Must not be empty.
	string identity;
	//! May switch RLS on and off and add or remove policies. Also gates rls_tables() and
	//! rls_policies(), so a connection that cannot change a policy cannot read one either.
	bool may_administer = false;
	//! Reads and writes every table with no filter and no WITH CHECK - what a backup, a restore or
	//! a migration needs. Deliberately all-or-nothing: a per-table bypass is expressible as a
	//! policy (`rls_current_user() = 'reporting' OR ...`), and making it a capability would be the
	//! first half of a grant system.
	bool may_bypass = false;
};

//! The principal bound to a connection, held in per-connection state rather than in a setting.
//! Nothing in SQL can reach registered_state, so a bound principal cannot be read back, raised,
//! lowered or cleared by a query.
class RLSPrincipalState : public ClientContextState {
public:
	static constexpr const char *REGISTERED_NAME = "rls_principal";

	static RLSPrincipalState &Get(ClientContext &context);

	//! Read from every thread evaluating rls_current_user() and from the optimizer, written only by
	//! RLSBindPrincipal and RLSClearPrincipal. Both are C++ entry points meant to be called while
	//! the connection is idle, so no writer races a query.
	bool bound = false;
	RLSPrincipal principal;
};

//! Binds a principal to a connection. This extension authenticates nothing and authorises nothing:
//! whoever calls this has already decided. Reachable from C++ alone - the embedding application, or
//! another extension from its ExtensionCallback::OnConnectionOpened - which is the whole of the
//! guarantee: a client that can only send SQL cannot choose its own identity or capabilities.
void RLSBindPrincipal(ClientContext &context, RLSPrincipal principal);

//! Releases the principal bound to a connection, so that a pooled connection handed back and
//! reused does not carry one session's capabilities into the next.
void RLSClearPrincipal(ClientContext &context);

//! Whether a principal was bound to this connection from C++.
bool RLSHasBoundPrincipal(ClientContext &context);

//===--------------------------------------------------------------------===//
// Sealing
//===--------------------------------------------------------------------===//

//! Seals the database: from here on only a bound principal has any capability at all. A connection
//! with none has no identity, may not administer policies and may not bypass them.
//!
//! One-way on purpose. A latch that only closes needs no reasoning about ordering or windows,
//! which a guarded toggle would; and the direction it moves in is the safe one.
void RLSSeal(DatabaseInstance &db);
bool RLSIsSealed(ClientContext &context);

//===--------------------------------------------------------------------===//
// The three questions enforcement asks
//===--------------------------------------------------------------------===//

//! The identity to evaluate policies against: the bound principal's, or - on an unsealed database
//! with nothing bound - the rls_user setting. Returns false when there is none, which leaves
//! rls_current_user() NULL and so denies every row an identity-based policy governs.
bool RLSTryGetCurrentIdentity(ClientContext &context, string &result);

//! Whether this connection may change or inspect policies. Unsealed and unbound means yes, which
//! is what keeps a plain DuckDB session able to declare its own policies.
bool RLSMayAdminister(ClientContext &context);

//! Whether this connection reads and writes unfiltered. Only ever true for a bound principal, so
//! no session acquires it by default in either mode.
bool RLSMayBypass(ClientContext &context);

//! Throws unless the connection may administer policies.
void RLSRequireAdministrator(ClientContext &context, const string &action);

} // namespace duckdb
