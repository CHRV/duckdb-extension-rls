#pragma once

#include "duckdb/main/client_context_state.hpp"
#include "rls/policy_store.hpp"

namespace duckdb {

//! Buffers policy changes for the duration of the surrounding transaction. Writes are visible to
//! the transaction that made them and become visible to everyone else only on COMMIT, so a
//! ROLLBACK leaves the policy catalog exactly as it was. Without this, rolling back a drop_policy
//! would leave a table permanently unprotected.
class RLSTransactionState : public ClientContextState {
public:
	static constexpr const char *REGISTERED_NAME = "rls_transaction_state";

	static RLSTransactionState &Get(ClientContext &context);

	//! Records an operation after validating it against what this transaction can see. Throws when
	//! the operation is not valid (duplicate policy name, dropping a policy that is not there).
	void Push(ClientContext &context, RLSOperation op);

	//! The state of a table as this transaction sees it: committed state plus its own pending
	//! changes. Returns false when RLS is not enabled for the table.
	bool TryGetEnabledState(ClientContext &context, const RLSTableKey &key, RLSTableState &result);
	//! Every known table, with pending changes applied, for introspection.
	vector<pair<RLSTableKey, RLSTableState>> List(ClientContext &context);

	void TransactionCommit(MetaTransaction &transaction, ClientContext &context) override;
	void TransactionRollback(MetaTransaction &transaction, ClientContext &context,
	                         optional_ptr<ErrorData> error) override;

private:
	//! State of a table including pending changes, whether or not RLS is enabled on it.
	RLSTableState VisibleState(ClientContext &context, const RLSTableKey &key, bool &known);

	vector<RLSOperation> pending;
};

} // namespace duckdb
