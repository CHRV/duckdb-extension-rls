#include "rls/policy_transaction.hpp"

#include "duckdb/common/mutex.hpp"
#include "duckdb/common/enums/optimizer_type.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/client_config.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/prepared_statement_data.hpp"
#include "rls/principal.hpp"

#include <algorithm>

namespace duckdb {

RLSTransactionState &RLSTransactionState::Get(ClientContext &context) {
	auto state = context.registered_state->GetOrCreate<RLSTransactionState>(RLSTransactionState::REGISTERED_NAME);
	if (!state) {
		throw InternalException("Failed to obtain the RLS transaction state");
	}
	return *state;
}

RLSTableState RLSTransactionState::VisibleState(ClientContext &context, const RLSTableKey &key, bool &known) {
	RLSTableState state;
	known = RLSPolicyStore::Get(context).TryGetState(key, state);
	for (auto &op : pending) {
		if (op.key == key) {
			known = true;
			ApplyRLSOperation(state, op);
		}
	}
	return state;
}

void RLSTransactionState::Push(ClientContext &context, RLSOperation op) {
	// Every path that changes a policy or switches RLS on a table funnels through here - the four
	// management functions and both statement forms - so this is the only place administration has
	// to be gated. Without it, enforcement is advisory: a session that can reach disable_rls can
	// undo every filter in one statement.
	RLSRequireAdministrator(context, "change row-level security policies");
	bool known = false;
	auto state = VisibleState(context, op.key, known);

	switch (op.type) {
	case RLSOperationType::ADD_POLICY:
		for (auto &existing : state.policies) {
			if (StringUtil::CIEquals(existing.name, op.policy.name)) {
				throw CatalogException("Policy '%s' already exists on table '%s'", op.policy.name, op.key.ToString());
			}
		}
		break;
	case RLSOperationType::DROP_POLICY: {
		bool found = false;
		for (auto &existing : state.policies) {
			if (StringUtil::CIEquals(existing.name, op.policy_name)) {
				found = true;
				break;
			}
		}
		if (!found) {
			throw CatalogException("Policy '%s' does not exist on table '%s'", op.policy_name, op.key.ToString());
		}
		break;
	}
	default:
		break;
	}

	pending.push_back(std::move(op));
}

bool RLSTransactionState::TryGetEnabledState(ClientContext &context, const RLSTableKey &key, RLSTableState &result) {
	bool known = false;
	auto state = VisibleState(context, key, known);
	if (!known || !state.enabled) {
		return false;
	}
	result = std::move(state);
	return true;
}

vector<pair<RLSTableKey, RLSTableState>> RLSTransactionState::List(ClientContext &context) {
	auto committed = RLSPolicyStore::Get(context).List();

	// Overlay pending operations, adding tables this transaction registered but has not committed.
	for (auto &op : pending) {
		bool found = false;
		for (auto &entry : committed) {
			if (entry.first == op.key) {
				ApplyRLSOperation(entry.second, op);
				found = true;
				break;
			}
		}
		if (!found) {
			RLSTableState state;
			ApplyRLSOperation(state, op);
			committed.emplace_back(op.key, std::move(state));
		}
	}

	std::sort(committed.begin(), committed.end(),
	          [](const pair<RLSTableKey, RLSTableState> &lhs, const pair<RLSTableKey, RLSTableState> &rhs) {
		          return lhs.first.ToString() < rhs.first.ToString();
	          });
	return committed;
}

bool RLSTransactionState::AnyTableProtected(ClientContext &context) {
	if (RLSPolicyStore::Get(context).HasEnabledTable()) {
		return true;
	}
	for (auto &op : pending) {
		if (op.type == RLSOperationType::ENABLE_TABLE) {
			return true;
		}
	}
	return false;
}

void RLSTransactionState::RefuseUnenforced(ClientContext &context) {
	auto &client_config = ClientConfig::GetConfig(context);
	auto &db_config = DBConfig::GetConfig(context);
	auto optimizer_off = !client_config.enable_optimizer;
	bool extension_off;
	{
		// disabled_optimizers lives on DBConfig, so it is shared by every connection, and every
		// legitimate writer holds config_lock (DBConfig::SetOption takes it before calling the
		// setting's set_global). Reading or erasing without it races a concurrent SET GLOBAL
		// replacing the whole set - not a stale read but a torn one, which corrupts the heap.
		// enable_optimizer next to it is ClientConfig, private to this connection, and needs none.
		lock_guard<mutex> config_guard(db_config.config_lock);
		extension_off = db_config.options.disabled_optimizers.count(OptimizerType::EXTENSION) > 0;
		db_config.options.disabled_optimizers.erase(OptimizerType::EXTENSION);
	}
	client_config.enable_optimizer = true;

	throw PermissionException(
	    "row-level security is applied while the query is optimized, so running without the optimizer would run "
	    "without it. %s has been reset and the query refused; disable row-level security on every table it "
	    "protects if the query really has to run unoptimized.",
	    optimizer_off ? "enable_optimizer" : (extension_off ? "disabled_optimizers" : "the optimizer setting"));
}

void RLSTransactionState::QueryBegin(ClientContext &context) {
	enforcement_ran = false;
	protecting_anything = AnyTableProtected(context) && !RLSMayBypass(context);
	if (!protecting_anything) {
		return;
	}
	auto &client_config = ClientConfig::GetConfig(context);
	auto &db_config = DBConfig::GetConfig(context);
	bool extension_off;
	{
		lock_guard<mutex> config_guard(db_config.config_lock);
		extension_off = db_config.options.disabled_optimizers.count(OptimizerType::EXTENSION) > 0;
	}
	if (client_config.enable_optimizer && !extension_off) {
		return;
	}
	// Refusing here rather than waiting for OnFinalizePrepare is what gives the clear error for the
	// ordinary case, where the session turned the optimizer off itself and no race is involved.
	RefuseUnenforced(context);
}

void RLSTransactionState::MarkEnforcementRan() {
	enforcement_ran = true;
}

RebindQueryInfo RLSTransactionState::OnFinalizePrepare(ClientContext &context, PreparedStatementData &prepared,
                                                       PreparedStatementMode) {
	if (!protecting_anything || enforcement_ran) {
		return RebindQueryInfo::DO_NOT_REBIND;
	}
	if (!prepared.properties.bound_all_parameters) {
		// Planning stopped before it reached the optimizer, so there is no plan yet for the pass to
		// have run on. Binding the parameters re-plans, and comes back through here.
		return RebindQueryInfo::DO_NOT_REBIND;
	}
	// The plan exists and enforcement never saw it. Between QueryBegin and now, someone switched
	// extension optimizers off database-wide.
	RefuseUnenforced(context);
	return RebindQueryInfo::DO_NOT_REBIND;
}

bool RLSTransactionState::CanRequestRebind() {
	return protecting_anything;
}

RebindQueryInfo RLSTransactionState::OnExecutePrepared(ClientContext &, PreparedStatementCallbackInfo &,
                                                       RebindQueryInfo current_rebind) {
	return protecting_anything ? RebindQueryInfo::ATTEMPT_TO_REBIND : current_rebind;
}

RebindQueryInfo RLSTransactionState::OnRebindPreparedStatement(ClientContext &, BindPreparedStatementCallbackInfo &,
                                                               RebindQueryInfo current_rebind) {
	return protecting_anything ? RebindQueryInfo::ATTEMPT_TO_REBIND : current_rebind;
}

void RLSTransactionState::TransactionCommit(MetaTransaction &, ClientContext &context) {
	if (pending.empty()) {
		return;
	}
	auto operations = std::move(pending);
	pending.clear();
	RLSPolicyStore::Get(context).Apply(operations);
}

void RLSTransactionState::TransactionRollback(MetaTransaction &, ClientContext &, optional_ptr<ErrorData>) {
	pending.clear();
}

} // namespace duckdb
