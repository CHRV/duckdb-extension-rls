#pragma once

#include "duckdb/common/string.hpp"
#include "duckdb/main/client_context_state.hpp"

namespace duckdb {

//! The identity a connection runs as, held in per-connection state rather than in a setting.
//! Nothing in SQL can reach registered_state, so an identity bound here cannot be read back out of
//! the connection, changed, or cleared by a query. That is what lets this extension enforce
//! policies against an identity without ever establishing one: authentication happens outside,
//! and the result is handed in through RLSBindIdentity.
class RLSIdentity : public ClientContextState {
public:
	static constexpr const char *REGISTERED_NAME = "rls_identity";

	static RLSIdentity &Get(ClientContext &context);

	//! Read from every thread evaluating rls_current_user(), written only by RLSBindIdentity and
	//! RLSClearIdentity. Both are C++ entry points meant to be called while the connection is idle
	//! - from ExtensionCallback::OnConnectionOpened, or by the embedder between statements - so
	//! there is no writer racing a query.
	bool bound = false;
	string identity;
};

//! Binds an identity to a connection. This extension authenticates nothing: whoever calls this has
//! already decided who the connection is, and everything downstream only enforces policies against
//! that decision. Reachable from C++ alone - the embedding application, or another extension from
//! its ExtensionCallback::OnConnectionOpened - which is the whole of the guarantee: a client that
//! can only send SQL cannot choose its own identity.
void RLSBindIdentity(ClientContext &context, const string &identity);

//! Releases the identity bound to a connection, so that a pooled connection handed back and reused
//! does not carry one session's identity into the next.
void RLSClearIdentity(ClientContext &context);

//! Whether an identity was bound to this connection from C++, as opposed to coming from the
//! rls_user setting.
bool RLSHasBoundIdentity(ClientContext &context);

//! The identity to evaluate policies against: the bound identity when there is one, the rls_user
//! setting otherwise. Returns false when neither is configured, which leaves rls_current_user()
//! NULL and so denies every row an identity-based policy governs.
bool RLSTryGetCurrentIdentity(ClientContext &context, string &result);

} // namespace duckdb
