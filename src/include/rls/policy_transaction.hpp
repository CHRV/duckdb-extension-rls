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
	//! the operation is not valid (duplicate policy name, dropping a policy that is not there), and,
	//! unless `conflicts_with_writes` is false, when another open transaction has written to the table:
	//! see RLSPolicyStore::RegisterWrite. A DROP TABLE and a rename that carries the policies across
	//! pass false: DuckDB lets those win over a concurrent write, which then fails on its own, or lands
	//! under the very policies it was planned with.
	void Push(ClientContext &context, RLSOperation op, bool conflicts_with_writes = true);
	//! Registers that this transaction writes to a table, before the enforcement pass reads that
	//! table's state for the write. A connection that may bypass has no check to miss and registers
	//! nothing.
	void RegisterWrite(ClientContext &context, TableCatalogEntry &table);
	//! The same for a prepared statement run without being planned again, by database.
	void RegisterDatabaseWrite(ClientContext &context, idx_t catalog_oid);

	//! The state of a table as this transaction sees it: committed state plus its own pending
	//! changes. Returns false when RLS is not enabled for the table - which includes a table this
	//! connection may bypass, since bypass is answered here rather than by skipping enforcement
	//! outright. The log is the one exception: it always comes back enabled, bypass or not.
	bool TryGetEnabledState(ClientContext &context, const RLSTableKey &key, RLSTableState &result);
	//! The same for the table a plan reads or writes, which also follows a rename this transaction's
	//! catalog snapshot predates; see RLSPolicyStore::TryGetState.
	bool TryGetEnabledState(ClientContext &context, TableCatalogEntry &table, RLSTableState &result);
	//! Records that this transaction renamed a table its policies were carried across with, for the
	//! store to remember once it commits.
	void RecordRename(RLSRename rename);
	//! Records that this transaction dropped a protected table and released its policies, for the
	//! store to remember once it commits.
	void RecordDrop(RLSDroppedTable drop);
	//! Every known table, with pending changes applied, for introspection.
	vector<pair<RLSTableKey, RLSTableState>> List(ClientContext &context);

	//! Whether this connection may read and write every protected table with no filter and no
	//! `WITH CHECK`, as answered for the query in progress. Callers outside TryGetEnabledState use
	//! this rather than asking rls/bypass.hpp directly, so that everyone downstream of QueryBegin
	//! agrees on one answer for the life of the query.
	bool MayBypass() const;

	//! Replays the policy logs of databases this connection has not seen yet, and answers bypass once
	//! for the query about to run.
	void QueryBegin(ClientContext &context) override;

	//! Calls QueryBegin if it has not already run for this query. ClientContext only calls QueryBegin
	//! on state that was registered before the query started, so a connection that reached the
	//! enforcement pass with no state registered - the connection that ran LOAD rls, or one an
	//! embedding application already had open - would otherwise skip it entirely, and the policy log
	//! would never be replayed. The enforcement pass calls
	//! this on itself as a second line of defence, belt and braces alongside registering state on
	//! every already-open connection when the extension loads.
	void EnsureQueryBegun(ClientContext &context);

	//! Refuses a plan the enforcement pass never saw. The pass runs from Planner::CreatePlan, which
	//! every statement goes through, so this is an invariant rather than a race to win: it holds
	//! whatever a later DuckDB changes about how statements are planned. It asks whether anything is
	//! protected afresh rather than trusting what QueryBegin saw, since another connection can commit
	//! enable_rls and a policy in between, and counts a reachable log as something to protect even
	//! for a connection that may bypass.
	RebindQueryInfo OnFinalizePrepare(ClientContext &context, PreparedStatementData &prepared_statement,
	                                  PreparedStatementMode mode) override;

	//! Recorded by the enforcement pass itself, as the first thing it does. The question is whether
	//! the pass was reached at all, not whether it found work, so this is set ahead of every early
	//! return it makes.
	void MarkEnforcementRan();

	//! Whether DuckDB should plan on a copy and ask OnFinalizePrepare about the result.
	bool CanRequestRebind() override;
	//! DuckDB 2.0 folded OnExecutePrepared into this one: bind_execute.cpp asks every registered
	//! state here, and nowhere else, whether executing a prepared statement should re-plan first.
	//! A statement prepared before a policy existed carries a plan with no filter in it, and policy
	//! changes are invisible to the catalog version DuckDB watches to decide on a rebind. So while
	//! any table is protected, a prepared statement is re-planned on execution rather than replayed.
	RebindQueryInfo OnRebindPreparedStatement(ClientContext &context, BindPreparedStatementCallbackInfo &info,
	                                          RebindQueryInfo current_rebind) override;

	void TransactionCommit(MetaTransaction &transaction, ClientContext &context) override;
	void TransactionRollback(MetaTransaction &transaction, ClientContext &context,
	                         optional_ptr<ErrorData> error) override;

private:
	//! State of a table including pending changes, whether or not RLS is enabled on it.
	RLSTableState VisibleState(ClientContext &context, const RLSTableKey &key, bool &known,
	                           idx_t table_oid = DConstants::INVALID_INDEX);
	bool TryGetEnabledState(ClientContext &context, const RLSTableKey &key, idx_t table_oid, RLSTableState &result);
	//! Whether any table is protected, counting what this transaction has not committed yet.
	bool AnyTableProtected(ClientContext &context);
	//! Releases the policy-change lock if this transaction holds it; a no-op otherwise. Called from
	//! both TransactionCommit and TransactionRollback, so that whichever way the transaction ends the
	//! lock is freed exactly once. A connection destroyed mid-transaction is covered without a
	//! destructor of its own: TransactionContext::~TransactionContext rolls back an active
	//! transaction, which fires TransactionRollback like any other rollback would.
	void ReleasePolicyChange(ClientContext &context);
	//! Forgets the writes this transaction registered, if any, on commit or rollback.
	void ReleaseWrites(ClientContext &context);

	vector<RLSOperation> pending;
	vector<RLSRename> pending_renames;
	vector<RLSDroppedTable> pending_drops;
	//! Policy expressions as RLSQualifyPolicyExpression rewrote them for the query in progress, keyed
	//! by database, schema and the recorded text. Cleared at QueryBegin, since what an unqualified
	//! name of a policy recorded before qualification resolves to can change between queries.
	unordered_map<string, string> qualified_expressions;
	//! The recorded expression with every catalog name in it qualified; see rls/policy_qualify.hpp.
	const string &QualifiedExpression(ClientContext &context, const RLSTableKey &key, const string &expression);
	//! Whether a table is protected from this connection, which already accounts for bypass. Reads
	//! may_bypass, so QueryBegin has to have answered it first.
	bool TablesProtected(ClientContext &context);

	//! Whether any table was protected when the current query began. Read by
	//! OnRebindPreparedStatement, which carries no context to look it up with.
	bool protecting_anything = false;
	//! Whether OnFinalizePrepare has anything to check: a protected table, or a reachable log, which
	//! is guarded for every connection, bypassing or not.
	bool checking_plans = false;
	//! Whether this connection may bypass, as answered once at QueryBegin for the query in progress.
	//! Cached rather than asked again on every call, because TryGetEnabledState is called once per
	//! scan and per write operator instead of once per plan, and RLSBypassFromSetting does a
	//! settings lookup each time. One answer per query is also more correct: rls/bypass.hpp already
	//! warns that swapping the check pointer under a running query gives that query whichever answer
	//! it happened to read, and asking once at the start is what makes that true of this state too.
	bool may_bypass = false;
	//! Whether the enforcement pass ran for the plan being prepared. Reset at the start of every
	//! query.
	bool enforcement_ran = false;
	//! Whether QueryBegin has ever run on this connection. Once it has, the state is registered and
	//! ClientContext calls it for every query from then on, so the one call EnsureQueryBegun has to
	//! make up for is the first - which is the only one that can be planned with no state.
	bool query_begun = false;
	//! The databases this connection has already seen loaded, passed to RLSLoadPersistedPolicies on
	//! every QueryBegin so the walk is cheap once nothing has been attached.
	RLSCatalogMemo catalog_memo;
	//! Whether this transaction currently holds RLSPolicyStore's policy-change lock. Set the first
	//! time Push takes it, and not reset until ReleasePolicyChange runs on commit or rollback - a
	//! transaction that pushes a change and then hits an error keeps the lock until it is explicitly
	//! committed or rolled back, which is the same shape as holding a lock in PostgreSQL and is the
	//! transaction still being alive rather than anything leaking.
	bool holds_policy_change = false;
	//! Whether this transaction has registered a write; see RegisterWrite.
	bool registered_writes = false;
	//! The bypass-check generation this connection last reconciled its own rls_bypass value against.
	//! Compared to RLSPolicyStore::GetBypassCheckGeneration() at the top of QueryBegin; see
	//! RLSForgetSessionBypassSetting for what a mismatch means and why it is corrected there.
	idx_t bypass_generation_seen = 0;
};

} // namespace duckdb
