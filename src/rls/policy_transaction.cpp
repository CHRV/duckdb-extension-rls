#include "rls/policy_transaction.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/common/mutex.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/exception/transaction_exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/attached_database.hpp"
#include "duckdb/main/client_config.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/settings.hpp"
#include "duckdb/main/prepared_statement_data.hpp"
#include "rls/bypass.hpp"
#include "rls/policy_persistence.hpp"
#include "rls/policy_qualify.hpp"

namespace duckdb {

RLSTransactionState &RLSTransactionState::Get(ClientContext &context) {
	auto state = context.registered_state->GetOrCreate<RLSTransactionState>(RLSTransactionState::REGISTERED_NAME);
	if (!state) {
		throw InternalException("Failed to obtain the RLS transaction state");
	}
	return *state;
}

RLSTableState RLSTransactionState::VisibleState(ClientContext &context, const RLSTableKey &key, bool &known,
                                                idx_t table_oid) {
	RLSTableState state;
	known = RLSPolicyStore::Get(context).TryGetState(key, state, table_oid);
	for (auto &op : pending) {
		if (op.key == key) {
			known = true;
			ApplyRLSOperation(state, op);
		}
	}
	return state;
}

//! The table a policy change is about, by oid too when this transaction can see it.
static RLSTableTarget ChangedTable(ClientContext &context, const RLSTableKey &key) {
	RLSTableTarget target;
	target.key = key;
	auto database = RLSFindDatabase(context, key.catalog_oid);
	if (database) {
		auto table = Catalog::GetEntry<TableCatalogEntry>(
		    context, QualifiedName(database->GetName(), Identifier(key.schema), Identifier(key.table)),
		    OnEntryNotFound::RETURN_NULL);
		if (table) {
			target.table_oid = table->oid;
		}
	}
	return target;
}

void RLSTransactionState::Push(ClientContext &context, RLSOperation op, bool conflicts_with_writes) {
	// Every path that changes a policy or switches RLS on a table funnels through here: the four
	// management functions and both statement forms.

	// The validation below is only ever as good as the state it checks against: on a database whose
	// log has not been replayed into this instance, an existing policy of this name would read as
	// absent and be silently replaced instead of reported as a duplicate. QueryBegin already replays
	// before every query, so this is ordinarily a no-op - the memo it shares with QueryBegin costs
	// one lookup per attached database once nothing has moved - but Push should not have to trust
	// that QueryBegin ran first.
	RLSLoadPersistedPolicies(context, catalog_memo);
	string unreadable;
	if (RLSPolicyStore::Get(context).TryGetUnreadableLog(op.key.catalog_oid, unreadable)) {
		throw InvalidInputException("%s", unreadable);
	}

	if (RLSIsPolicyLog(op.key)) {
		// Enforcement already reports the log as protected with no policy, so a policy declared on it
		// would decide nothing. Saying so is better than recording an operation that has no effect -
		// and better than writing that operation into the very table it claims to be about.
		throw PermissionException("'%s.%s' is where row-level security keeps the policies of this database; it is "
		                          "protected by the extension itself and takes no policy of its own",
		                          RLS_LOG_SCHEMA, RLS_LOG_TABLE);
	}

	if (!holds_policy_change) {
		if (!RLSPolicyStore::Get(context).TryBeginPolicyChange()) {
			throw TransactionException(
			    "another transaction is changing row-level security policies on this database. Policy changes are "
			    "serialised, so that two of them cannot both pass a check only one of them can keep; retry once it "
			    "has committed or rolled back.");
		}
		holds_policy_change = true;
	}
	if (conflicts_with_writes) {
		RLSPolicyStore::Get(context).MarkPolicyChange(ChangedTable(context, op.key), context.GetConnectionId());
	}

	bool known = false;
	auto state = VisibleState(context, op.key, known);

	switch (op.type) {
	case RLSOperationType::ADD_POLICY:
		for (auto &existing : state.policies) {
			if (StringUtil::CIEquals(existing.name, op.policy.name)) {
				throw CatalogException("Policy '%s' already exists on table '%s'", op.policy.name,
				                       RLSTableKeyName(context, op.key));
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
			throw CatalogException("Policy '%s' does not exist on table '%s'", op.policy_name,
			                       RLSTableKeyName(context, op.key));
		}
		break;
	}
	default:
		break;
	}

	// Written down before it is buffered, inside the caller's transaction, so that the file and the
	// in-memory store commit and roll back as one. A database that cannot hold a log - in memory, or
	// attached read-only - is skipped here and reported as unpersisted by rls_tables().
	RLSPersistOperation(context, op);
	pending.push_back(std::move(op));
}

bool RLSTransactionState::TryGetEnabledState(ClientContext &context, const RLSTableKey &key, RLSTableState &result) {
	return TryGetEnabledState(context, key, DConstants::INVALID_INDEX, result);
}

bool RLSTransactionState::TryGetEnabledState(ClientContext &context, TableCatalogEntry &table, RLSTableState &result) {
	return TryGetEnabledState(context, RLSTableKeyFor(table), table.oid, result);
}

void RLSTransactionState::RegisterWrite(ClientContext &context, TableCatalogEntry &table) {
	if (MayBypass()) {
		return;
	}
	RLSTableTarget target;
	target.key = RLSTableKeyFor(table);
	target.table_oid = table.oid;
	RLSPolicyStore::Get(context).RegisterWrite(target, context.GetConnectionId());
	registered_writes = true;
}

void RLSTransactionState::RegisterDatabaseWrite(ClientContext &context, idx_t catalog_oid) {
	if (MayBypass()) {
		return;
	}
	RLSPolicyStore::Get(context).RegisterDatabaseWrite(catalog_oid, context.GetConnectionId());
	registered_writes = true;
}

void RLSTransactionState::ReleaseWrites(ClientContext &context) {
	if (!registered_writes) {
		return;
	}
	RLSPolicyStore::Get(context).ReleaseWrites(context.GetConnectionId());
	registered_writes = false;
}

void RLSTransactionState::RecordRename(RLSRename rename) {
	pending_renames.push_back(std::move(rename));
}

void RLSTransactionState::RecordDrop(RLSDroppedTable drop) {
	pending_drops.push_back(std::move(drop));
}

bool RLSTransactionState::TryGetEnabledState(ClientContext &context, const RLSTableKey &key, idx_t table_oid,
                                             RLSTableState &result) {
	if (RLSIsPolicyLog(key)) {
		// The log is protected by the extension whose policies it holds: enabled, with no policy at
		// all, which is deny by default. A query therefore reads no row of it and writes none, while
		// the extension's own reads and writes go through the storage layer and never meet
		// enforcement. It is not registered in the store, so it is not a table rls_tables() lists and
		// not one disable_rls() can reach - the protection is the fact that it is the log. This has
		// to stay first and unconditional, ahead of the bypass check below: bypass is about the
		// tables a policy protects, not about the place the policies themselves are kept.
		result = RLSTableState();
		result.enabled = true;
		return true;
	}
	// Bypass is answered here, per table, rather than by skipping the whole enforcement pass: a
	// bypassing connection sees every table as unprotected, which the caller then treats exactly as
	// it would treat a table nobody ever enabled RLS on. Answering it below the RLSIsPolicyLog branch
	// above, rather than above it, is what keeps the log itself out of reach of bypass.
	// A database attached by another connection since this query began has not been loaded by
	// QueryBegin; its policies are read now, before its table is.
	RLSLoadDatabase(context, key.catalog_oid, catalog_memo);
	// A database whose log could not be read has policies this build cannot see, so its tables are
	// refused rather than read unprotected - to a bypassing connection too, since nobody can say what
	// the log would have granted. Asked of the store each time rather than once per query, so that a
	// log found unreadable since is refused too.
	string unreadable;
	if (RLSPolicyStore::Get(context).TryGetUnreadableLog(key.catalog_oid, unreadable)) {
		throw InvalidInputException("%s", unreadable);
	}
	if (may_bypass) {
		return false;
	}
	bool known = false;
	auto state = VisibleState(context, key, known, table_oid);
	if (!known || !state.enabled) {
		return false;
	}
	// A policy created by this build is stored qualified, and qualifying it again changes nothing.
	// One recorded before that is qualified here, before anything binds it, so that no name in it is
	// left for the connection's temp catalog or search_path to resolve.
	for (auto &policy : state.policies) {
		policy.using_expr = QualifiedExpression(context, key, policy.using_expr);
		if (!policy.check_expr.empty()) {
			policy.check_expr = QualifiedExpression(context, key, policy.check_expr);
		}
	}
	result = std::move(state);
	return true;
}

const string &RLSTransactionState::QualifiedExpression(ClientContext &context, const RLSTableKey &key,
                                                       const string &expression) {
	auto cache_key = to_string(key.catalog_oid) + '\0' + key.schema + '\0' + expression;
	auto entry = qualified_expressions.find(cache_key);
	if (entry != qualified_expressions.end()) {
		return entry->second;
	}
	auto database = RLSFindDatabase(context, key.catalog_oid);
	if (!database) {
		throw CatalogException("Table '%s' does not exist", RLSTableKeyName(context, key));
	}
	auto qualified = RLSQualifyPolicyExpression(context, expression, database->GetCatalog(), key.schema,
	                                            RLSNameResolution::RECORDED);
	return qualified_expressions.emplace(std::move(cache_key), std::move(qualified)).first->second;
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
	return committed;
}

bool RLSTransactionState::MayBypass() const {
	return may_bypass;
}

bool RLSTransactionState::AnyTableProtected(ClientContext &context) {
	if (pending.empty()) {
		// The overwhelmingly common case, and the counter is exact for it.
		return RLSPolicyStore::Get(context).HasEnabledTable();
	}
	// With changes in flight the counter is the committed answer, not this transaction's. List
	// already applies the overlay, and a transaction that is mid policy change is running a
	// management statement rather than a query, so walking it is not on any hot path.
	for (auto &entry : List(context)) {
		if (entry.second.enabled) {
			return true;
		}
	}
	return false;
}

bool RLSTransactionState::TablesProtected(ClientContext &context) {
	return AnyTableProtected(context) && !may_bypass;
}

void RLSTransactionState::QueryBegin(ClientContext &context) {
	// Set ahead of everything else, so EnsureQueryBegun can tell whether this already ran for the
	// query in progress before doing anything else that only makes sense once.
	query_begun = true;
	// Ahead of everything else: a database whose policies are still on disk reads as a database with
	// no policies, and the question below - is anything protected - would answer no. Replaying here
	// is what puts a reopened database's policies in force for the first statement to touch it. The
	// memo is this connection's own, so a database this connection has already seen loaded costs one
	// set lookup here, even though the store itself is shared and locked.
	RLSLoadPersistedPolicies(context, catalog_memo);
	enforcement_ran = false;
	qualified_expressions.clear();
	// A check being installed or removed is the moment a value this connection set for itself for
	// rls_bypass stops meaning what it meant, in either direction: a leftover `true` would grant
	// bypass under a newly installed check that reads the setting, and a leftover `false` would deny
	// it under one that used to ignore the setting and no longer does. The installing thread cannot
	// safely reach into this connection's settings, so this is the first point after the change where
	// the connection itself can say so. Generation 0 on both sides means a database nobody ever
	// installed a check on never clears anything, so the ordinary SET rls_bypass path is untouched.
	auto &store = RLSPolicyStore::Get(context);
	auto generation = store.GetBypassCheckGeneration();
	if (generation != bypass_generation_seen) {
		bypass_generation_seen = generation;
		RLSForgetSessionBypassSetting(context);
	}
	// Answered once per query rather than asked afresh by every caller: TryGetEnabledState is now
	// called once per scan and per write operator instead of once per plan, and RLSBypassFromSetting
	// does a settings lookup each time. One answer per query is also more correct - rls/bypass.hpp
	// already warns that swapping the check pointer under a running query gives that query whichever
	// answer it happened to read, and caching it here is what makes that true of every caller that
	// reads may_bypass instead of asking rls/bypass.hpp directly.
	may_bypass = RLSMayBypass(context);
	protecting_anything = TablesProtected(context);
	// OnFinalizePrepare refuses a plan the pass never saw whenever a log is reachable, but DuckDB only
	// calls it while CanRequestRebind says yes, so that has to count the log as well. The price is
	// that DuckDB copies every statement first; a statement that cannot be copied, a pre-built
	// LogicalPlanStatement, is refused - the fail-closed direction.
	checking_plans = protecting_anything || store.HasReachablePolicyLog();
}

void RLSTransactionState::EnsureQueryBegun(ClientContext &context) {
	if (query_begun) {
		return;
	}
	QueryBegin(context);
}

void RLSTransactionState::MarkEnforcementRan() {
	enforcement_ran = true;
}

RebindQueryInfo RLSTransactionState::OnFinalizePrepare(ClientContext &context, PreparedStatementData &prepared,
                                                       PreparedStatementMode) {
	if (enforcement_ran) {
		return RebindQueryInfo::DO_NOT_REBIND;
	}
	if (!prepared.properties.bound_all_parameters) {
		// Planning stopped before there was a plan for the pass to run on. Binding the parameters
		// re-plans, and comes back through here.
		return RebindQueryInfo::DO_NOT_REBIND;
	}
	// The log is enforced for every connection, bypassing or not, so it counts even when no table is
	// protected from this one.
	if (!TablesProtected(context) && !RLSPolicyStore::Get(context).HasReachablePolicyLog()) {
		return RebindQueryInfo::DO_NOT_REBIND;
	}
	throw PermissionException("row-level security was not applied to the plan of this statement, so it is refused");
}

bool RLSTransactionState::CanRequestRebind() {
	return checking_plans;
}

RebindQueryInfo RLSTransactionState::OnRebindPreparedStatement(ClientContext &context,
                                                               BindPreparedStatementCallbackInfo &info,
                                                               RebindQueryInfo current_rebind) {
	if (protecting_anything) {
		return RebindQueryInfo::ATTEMPT_TO_REBIND;
	}
	// Run as prepared, a write is not planned again, so the enforcement pass does not register it.
	// Its plan has no checks in it - nothing was protected when this query began - so a policy change
	// committed while it runs would leave its rows unchecked; registering its databases is what makes
	// the two conflict. The tables it writes are not at hand here, only the databases it modifies.
	if (current_rebind == RebindQueryInfo::DO_NOT_REBIND &&
	    !info.prepared_statement.properties.modified_databases.empty()) {
		for (auto &modified : info.prepared_statement.properties.modified_databases) {
			RegisterDatabaseWrite(context, modified.second.identity.catalog_oid);
		}
		// Registered first, then asked afresh, as the enforcement pass registers before it reads: a
		// change committed in full since QueryBegin, past the registration it would have conflicted
		// with, is in the store by now, and the plan is made again under it. No other change can
		// start on these databases until this transaction ends.
		if (TablesProtected(context)) {
			return RebindQueryInfo::ATTEMPT_TO_REBIND;
		}
	}
	// A DROP, ALTER or CREATE OR REPLACE is checked against what the policies read, and a rename
	// planned to carry them across, when it is planned - for a bypassing connection too, which the
	// line above lets through. One prepared before a policy existed has to be planned again.
	switch (info.prepared_statement.statement_type) {
	case StatementType::ALTER_STATEMENT:
	case StatementType::DROP_STATEMENT:
	case StatementType::CREATE_STATEMENT:
		if (!List(context).empty()) {
			return RebindQueryInfo::ATTEMPT_TO_REBIND;
		}
		break;
	default:
		break;
	}
	return current_rebind;
}

void RLSTransactionState::ReleasePolicyChange(ClientContext &context) {
	if (!holds_policy_change) {
		return;
	}
	RLSPolicyStore::Get(context).EndPolicyChange();
	holds_policy_change = false;
}

void RLSTransactionState::TransactionCommit(MetaTransaction &, ClientContext &context) {
	auto operations = std::move(pending);
	pending.clear();
	auto renames = std::move(pending_renames);
	pending_renames.clear();
	auto drops = std::move(pending_drops);
	pending_drops.clear();
	if (!operations.empty() || !renames.empty() || !drops.empty()) {
		RLSPolicyStore::Get(context).Apply(operations, renames, drops);
	}
	// Released after Apply, not before: the lock's whole job is to keep a second transaction from
	// validating against this instance's committed state until this one has actually landed in it.
	// That goes for the tables it marks as changing too: a write planned before Apply would read the
	// state from before the change.
	ReleasePolicyChange(context);
	ReleaseWrites(context);
}

void RLSTransactionState::TransactionRollback(MetaTransaction &, ClientContext &context, optional_ptr<ErrorData>) {
	pending.clear();
	pending_renames.clear();
	pending_drops.clear();
	// The same release as TransactionCommit, so that a transaction which pushed a change and then
	// rolled back frees the next one to proceed. A connection destroyed mid-transaction is covered
	// without any destructor here: TransactionContext::~TransactionContext rolls back an active
	// transaction, which calls this like any other rollback would.
	ReleasePolicyChange(context);
	ReleaseWrites(context);
}

} // namespace duckdb
