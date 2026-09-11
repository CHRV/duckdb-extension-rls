#include "rls/policy_transaction.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"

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
