#include "rls/bypass.hpp"

#include "duckdb/common/types/value.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/config.hpp"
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
	if (check) {
		// The setting stops deciding here, and SET rls_bypass is refused from now on - so a value
		// it happens to be holding would read true on a connection being filtered like any other,
		// with nothing able to correct it. Clearing it is what keeps it honest, and is done ahead
		// of the install so that the refusal does not fire on this very write.
		//
		// This reaches only the database-wide value; a session that had already set one of its own
		// is corrected separately, the next time that connection begins a query - see
		// RLSForgetSessionBypassSetting and RLSPolicyStore::GetBypassCheckGeneration - so there is no
		// longer a reason to insist on installing the check before connections start serving queries
		// just to avoid that case.
		auto &config = DBConfig::GetConfig(db);
		ExtensionOption option;
		if (config.TryGetExtensionOption(Identifier(RLS_BYPASS_SETTING), option)) {
			config.ResetOption(option);
		}
	}
	// The check lives beside the policies, in the DatabaseInstance object cache, because it is
	// scoped exactly as they are: to one database, out of reach of SQL, for the life of the
	// instance.
	RLSPolicyStore::Get(db).SetBypassCheck(check);
}

bool RLSBypassCheckIsDefault(ClientContext &context) {
	return RLSPolicyStore::Get(context).BypassCheckIsDefault();
}

bool RLSMayBypass(ClientContext &context) {
	auto check = RLSPolicyStore::Get(context).GetBypassCheck();
	return check ? check(context) : RLSBypassFromSetting(context);
}

void RLSForgetSessionBypassSetting(ClientContext &context) {
	auto &config = DBConfig::GetConfig(context);
	optional_ptr<const ConfigurationOption> option;
	auto index = config.TryGetSettingIndex(Identifier(RLS_BYPASS_SETTING), option);
	if (!index.IsValid()) {
		return;
	}
	context.config.user_settings.ClearSetting(index.GetIndex());
}

} // namespace duckdb
