#include "rls/bypass.hpp"

#include "duckdb/common/types/value.hpp"
#include "duckdb/main/client_context.hpp"
#include "rls/policy_store.hpp"

namespace duckdb {

const char *const RLS_BYPASS_SETTING = "rls_bypass";

bool RLSBypassFromSetting(ClientContext &context) {
	// TryGetCurrentSetting resolves the session value first and falls back to the global one, which
	// is exactly the two spellings the setting is meant to answer to.
	Value setting;
	if (!context.TryGetCurrentSetting(RLS_BYPASS_SETTING, setting) || setting.IsNull()) {
		return false;
	}
	return BooleanValue::Get(setting);
}

void RLSSetBypassCheck(DatabaseInstance &db, rls_bypass_check_t check) {
	// The check lives beside the policies, in the DatabaseInstance object cache, because it is
	// scoped exactly as they are: to one database, out of reach of SQL, for the life of the
	// instance.
	RLSPolicyStore::Get(db).SetBypassCheck(check);
}

bool RLSBypassCheckIsDefault(ClientContext &context) {
	return RLSPolicyStore::Get(context).GetBypassCheck() == RLSBypassFromSetting;
}

bool RLSMayBypass(ClientContext &context) {
	return RLSPolicyStore::Get(context).GetBypassCheck()(context);
}

} // namespace duckdb
