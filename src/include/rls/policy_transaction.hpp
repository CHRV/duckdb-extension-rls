#pragma once

#include "duckdb/main/client_context_state.hpp"
#include "rls/policy_persistence.hpp"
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
	//! changes. Returns false when RLS is not enabled for the table - which includes a table this
	//! connection may bypass, since bypass is answered here rather than by skipping enforcement
	//! outright. The log is the one exception: it always comes back enabled, bypass or not.
	bool TryGetEnabledState(ClientContext &context, const RLSTableKey &key, RLSTableState &result);
	//! Every known table, with pending changes applied, for introspection.
	vector<pair<RLSTableKey, RLSTableState>> List(ClientContext &context);

	//! Whether this connection may read and write every protected table with no filter and no
	//! `WITH CHECK`, as answered for the query in progress. Callers outside TryGetEnabledState use
	//! this rather than asking rls/bypass.hpp directly, so that everyone downstream of QueryBegin
	//! agrees on one answer for the life of the query.
	bool MayBypass() const;

	//! Refuses a query that would run with enforcement switched off. Enforcement is an optimizer
	//! pass, so a session that disabled the optimizer - or just the extension optimizers - would
	//! read every protected table unfiltered.
	void QueryBegin(ClientContext &context) override;

	//! Calls QueryBegin if it has not already run for this query. ClientContext only calls QueryBegin
	//! on state that was registered before the query started, so a connection that reached the
	//! optimizer pass with no state registered - the connection that ran LOAD rls, or one an
	//! embedding application already had open - would otherwise skip it entirely: the policy log
	//! would never be replayed and the up-front refusal would never run. The enforcement pass calls
	//! this on itself as a second line of defence, belt and braces alongside registering state on
	//! every already-open connection when the extension loads.
	void EnsureQueryBegun(ClientContext &context);

	//! Asks the same question again once the plan exists, and this is the check that actually
	//! holds. QueryBegin reads a precondition, and disabled_optimizers is database-wide: another
	//! connection can switch extension optimizers off in the window between that check and this
	//! statement being optimized, and the plan comes back with no filter in it. Nothing about that
	//! connection has to be privileged - the setting is plain DuckDB - so the window is reachable
	//! by anyone who can send SQL. Verifying after the fact that the pass ran leaves no window. It
	//! re-asks whether any table is protected rather than trusting the snapshot QueryBegin took,
	//! because that snapshot can itself go stale: another connection can commit enable_rls and a
	//! policy in the window between this query's QueryBegin and its optimizer pass, and the earlier
	//! answer of "nothing protected" would otherwise stand even though it no longer holds. It also
	//! checks whether the log is reachable, for the same reason QueryBegin does: a database that
	//! keeps one has something to enforce even with no table protected, and even for a connection
	//! that may bypass. Bypass itself is read from the cached answer rather than asked again, since
	//! it cannot have changed since QueryBegin without also changing which query this is.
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
	//! Releases the policy-change lock if this transaction holds it; a no-op otherwise. Called from
	//! both TransactionCommit and TransactionRollback, so that whichever way the transaction ends the
	//! lock is freed exactly once. A connection destroyed mid-transaction is covered without a
	//! destructor of its own: TransactionContext::~TransactionContext rolls back an active
	//! transaction, which fires TransactionRollback like any other rollback would.
	void ReleasePolicyChange(ClientContext &context);

	vector<RLSOperation> pending;
	//! Resets whichever optimizer setting is off and fails the query, naming the setting. Putting
	//! it back first is what keeps the session usable: the query that would have run unprotected is
	//! the one that fails, and the next one runs normally. `any_table_protected` picks which advice
	//! the message closes with: a database with a policy log but no protected table has no table to
	//! name and nothing to disable, so it gets a different sentence.
	void RefuseUnenforced(ClientContext &context, bool any_table_protected);
	//! Whether the current query has anything for enforcement to refuse running unoptimized for:
	//! either a protected table, or a policy log, which is enforced for every connection whether or
	//! not it may bypass - see RLSPolicyStore::HasReachablePolicyLog. `tables_protected` is set to
	//! the first half alone, which already accounts for bypass. Reads may_bypass, so QueryBegin has to
	//! have answered it first.
	bool EnforcementRequired(ClientContext &context, RLSPolicyStore &store, bool &tables_protected);

	//! Whether any table was protected when the current query began. CanRequestRebind carries no
	//! context to look it up with, and QueryBegin runs before anything is planned.
	bool protecting_anything = false;
	//! Whether this connection may bypass, as answered once at QueryBegin for the query in progress.
	//! Cached rather than asked again on every call, because TryGetEnabledState is called once per
	//! scan and per write operator instead of once per plan, and RLSBypassFromSetting does a
	//! settings lookup each time. One answer per query is also more correct: rls/bypass.hpp already
	//! warns that swapping the check pointer under a running query gives that query whichever answer
	//! it happened to read, and asking once at the start is what makes that true of this state too.
	bool may_bypass = false;
	//! Whether some attached database's log could not be read when the current query began. Lets
	//! TryGetEnabledState skip asking the store which one on every scan of a healthy instance.
	bool log_unreadable = false;
	//! Whether the enforcement pass ran for the plan being prepared. Reset at the start of every
	//! query.
	bool enforcement_ran = false;
	//! Whether QueryBegin has ever run on this connection. Once it has, the state is registered and
	//! ClientContext calls it for every query from then on, so the one call EnsureQueryBegun has to
	//! make up for is the first - which is the only one that can reach the optimizer with no state.
	bool query_begun = false;
	//! What this connection has already reconciled against the store's catalog identity, passed to
	//! RLSLoadPersistedPolicies on every QueryBegin so the walk is cheap once nothing has moved. A
	//! detached database's entry is left in here on purpose: it costs one map slot and is never
	//! consulted again, since DatabaseManager::NextOid never reuses an oid.
	RLSCatalogMemo catalog_memo;
	//! Whether this transaction currently holds RLSPolicyStore's policy-change lock. Set the first
	//! time Push takes it, and not reset until ReleasePolicyChange runs on commit or rollback - a
	//! transaction that pushes a change and then hits an error keeps the lock until it is explicitly
	//! committed or rolled back, which is the same shape as holding a lock in PostgreSQL and is the
	//! transaction still being alive rather than anything leaking.
	bool holds_policy_change = false;
	//! The bypass-check generation this connection last reconciled its own rls_bypass value against.
	//! Compared to RLSPolicyStore::GetBypassCheckGeneration() at the top of QueryBegin; see
	//! RLSForgetSessionBypassSetting for what a mismatch means and why it is corrected there.
	idx_t bypass_generation_seen = 0;
};

} // namespace duckdb
