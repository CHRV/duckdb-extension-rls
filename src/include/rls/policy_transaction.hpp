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

	//! Refuses a query that would run with enforcement switched off. Enforcement is an optimizer
	//! pass, so a session that disabled the optimizer - or just the extension optimizers - would
	//! read every protected table unfiltered.
	void QueryBegin(ClientContext &context) override;

	//! Asks the same question again once the plan exists, and this is the check that actually
	//! holds. QueryBegin reads a precondition, and disabled_optimizers is database-wide: another
	//! connection can switch extension optimizers off in the window between that check and this
	//! statement being optimized, and the plan comes back with no filter in it. Nothing about that
	//! connection has to be privileged - the setting is plain DuckDB - so the window is reachable
	//! by anyone who can send SQL. Verifying after the fact that the pass ran leaves no window.
	RebindQueryInfo OnFinalizePrepare(ClientContext &context, PreparedStatementData &prepared_statement,
	                                  PreparedStatementMode mode) override;

	//! Recorded by the enforcement pass itself, as the first thing it does. The question is whether
	//! the pass was reached at all, not whether it found work, so this is set ahead of every early
	//! return it makes.
	void MarkEnforcementRan();

	//! A statement prepared before a policy existed carries a plan with no filter in it, and policy
	//! changes are invisible to the catalog version DuckDB watches to decide on a rebind. So while
	//! any table is protected, a prepared statement is re-planned on execution rather than replayed.
	bool CanRequestRebind() override;
	//! DuckDB 2.0 folded OnExecutePrepared into this one: bind_execute.cpp asks every registered
	//! state here, and nowhere else, whether executing a prepared statement should re-plan first.
	RebindQueryInfo OnRebindPreparedStatement(ClientContext &context, BindPreparedStatementCallbackInfo &info,
	                                          RebindQueryInfo current_rebind) override;

	void TransactionCommit(MetaTransaction &transaction, ClientContext &context) override;
	void TransactionRollback(MetaTransaction &transaction, ClientContext &context,
	                         optional_ptr<ErrorData> error) override;

private:
	//! State of a table including pending changes, whether or not RLS is enabled on it.
	RLSTableState VisibleState(ClientContext &context, const RLSTableKey &key, bool &known);
	//! Whether any table is protected, counting what this transaction has not committed yet.
	bool AnyTableProtected(ClientContext &context);

	vector<RLSOperation> pending;
	//! Resets whichever optimizer setting is off and fails the query, naming the setting. Putting
	//! it back first is what keeps the session usable: the query that would have run unprotected is
	//! the one that fails, and the next one runs normally.
	void RefuseUnenforced(ClientContext &context);

	//! Whether any table was protected when the current query began. CanRequestRebind carries no
	//! context to look it up with, and QueryBegin runs before anything is planned.
	bool protecting_anything = false;
	//! Whether the enforcement pass ran for the plan being prepared. Reset at the start of every
	//! query.
	bool enforcement_ran = false;
};

} // namespace duckdb
