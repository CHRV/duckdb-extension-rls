#include "rls/principal.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/database.hpp"
#include "rls/policy_functions.hpp"
#include "rls/policy_store.hpp"

namespace duckdb {

RLSPrincipalState &RLSPrincipalState::Get(ClientContext &context) {
	auto state = context.registered_state->GetOrCreate<RLSPrincipalState>(RLSPrincipalState::REGISTERED_NAME);
	if (!state) {
		throw InternalException("Failed to obtain the RLS principal state");
	}
	return *state;
}

void RLSBindPrincipal(ClientContext &context, RLSPrincipal principal) {
	if (principal.identity.empty()) {
		// An empty identity would read as "nobody" and quietly deny every row, which is what a
		// caller that failed to produce one would hand over. Refusing it means a bug upstream
		// surfaces as an error rather than as an empty result set.
		throw InvalidInputException("an RLS identity must not be empty; release one with RLSClearPrincipal instead");
	}
	auto &state = RLSPrincipalState::Get(context);
	state.principal = std::move(principal);
	state.bound = true;
}

void RLSClearPrincipal(ClientContext &context) {
	auto &state = RLSPrincipalState::Get(context);
	state.principal = RLSPrincipal();
	state.bound = false;
}

bool RLSHasBoundPrincipal(ClientContext &context) {
	return RLSPrincipalState::Get(context).bound;
}

//===--------------------------------------------------------------------===//
// Sealing
//===--------------------------------------------------------------------===//

void RLSSeal(DatabaseInstance &db) {
	// The latch lives beside the policies, in the DatabaseInstance object cache, because it is
	// scoped exactly as they are: to one database, out of reach of SQL, for the life of the
	// instance.
	RLSPolicyStore::Get(db).Seal();
}

bool RLSIsSealed(ClientContext &context) {
	return RLSPolicyStore::Get(context).IsSealed();
}

//===--------------------------------------------------------------------===//
// The three questions enforcement asks
//===--------------------------------------------------------------------===//

bool RLSTryGetCurrentIdentity(ClientContext &context, string &result) {
	auto &state = RLSPrincipalState::Get(context);
	if (state.bound) {
		result = state.principal.identity;
		return true;
	}
	if (RLSIsSealed(context)) {
		// Sealed and unbound: nobody spoke for this connection, so it is nobody.
		return false;
	}
	// Unsealed, so fall back to the setting. A connection nobody spoke for behaves exactly as it
	// did before principals could be bound at all.
	Value setting;
	if (!context.TryGetCurrentSetting(RLS_USER_SETTING, setting) || setting.IsNull()) {
		return false;
	}
	auto configured = setting.ToString();
	if (configured.empty()) {
		return false;
	}
	result = configured;
	return true;
}

bool RLSMayAdminister(ClientContext &context) {
	auto &state = RLSPrincipalState::Get(context);
	if (state.bound) {
		return state.principal.may_administer;
	}
	// Unsealed and unbound is the plain-DuckDB case: a session declares its own policies, exactly
	// as it always could. Sealing is what takes that away.
	return !RLSIsSealed(context);
}

bool RLSMayBypass(ClientContext &context) {
	// Never granted by default, in either mode. Bypassing is something an embedder asks for by
	// name; nothing should acquire it by being early, unbound, or unsealed.
	auto &state = RLSPrincipalState::Get(context);
	return state.bound && state.principal.may_bypass;
}

void RLSRequireAdministrator(ClientContext &context, const string &action) {
	if (RLSMayAdminister(context)) {
		return;
	}
	// The two ways to get here are different problems - one is a connection nobody spoke for, the
	// other a principal that was spoken for and denied - and the person reading the error is
	// looking for different code in each case.
	if (RLSHasBoundPrincipal(context)) {
		throw PermissionException("this connection may not %s: the principal bound to it is not an administrator",
		                          action);
	}
	throw PermissionException("this connection may not %s: row-level security is sealed and no principal is bound to "
	                          "this connection. The embedding application binds one with RLSBindPrincipal",
	                          action);
}

} // namespace duckdb
