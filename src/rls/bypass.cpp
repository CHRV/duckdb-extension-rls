#include "rls/bypass.hpp"

#include "duckdb/common/types/value.hpp"
#include "duckdb/main/client_context.hpp"

namespace duckdb {

const char *const RLS_BYPASS_SETTING = "rls_bypass";

bool RLSMayBypass(ClientContext &context) {
	// TryGetCurrentSetting resolves the session value first and falls back to the global one, which
	// is exactly the two spellings the setting is meant to answer to.
	Value setting;
	if (!context.TryGetCurrentSetting(RLS_BYPASS_SETTING, setting) || setting.IsNull()) {
		return false;
	}
	return BooleanValue::Get(setting);
}

} // namespace duckdb
