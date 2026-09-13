#include "rls/identity.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/main/client_context.hpp"
#include "rls/policy_functions.hpp"

namespace duckdb {

RLSIdentity &RLSIdentity::Get(ClientContext &context) {
	auto state = context.registered_state->GetOrCreate<RLSIdentity>(RLSIdentity::REGISTERED_NAME);
	if (!state) {
		throw InternalException("Failed to obtain the RLS identity state");
	}
	return *state;
}

void RLSBindIdentity(ClientContext &context, const string &identity) {
	if (identity.empty()) {
		// An empty identity would read as "nobody" and quietly deny every row, which is what a
		// caller that failed to produce one would hand over. Refusing it means a bug upstream
		// surfaces as an error rather than as an empty result set.
		throw InvalidInputException("an RLS identity must not be empty; release one with RLSClearIdentity instead");
	}
	auto &state = RLSIdentity::Get(context);
	state.identity = identity;
	state.bound = true;
}

void RLSClearIdentity(ClientContext &context) {
	auto &state = RLSIdentity::Get(context);
	state.identity.clear();
	state.bound = false;
}

bool RLSHasBoundIdentity(ClientContext &context) {
	return RLSIdentity::Get(context).bound;
}

bool RLSTryGetCurrentIdentity(ClientContext &context, string &result) {
	auto &state = RLSIdentity::Get(context);
	if (state.bound) {
		result = state.identity;
		return true;
	}
	// Nothing was bound, so fall back to the setting. A connection nobody spoke for behaves exactly
	// as it did before identities could be bound at all.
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

} // namespace duckdb
