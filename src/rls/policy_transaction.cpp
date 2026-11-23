#include "rls/policy_transaction.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/common/mutex.hpp"
#include "duckdb/common/enums/optimizer_type.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/exception/transaction_exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/client_config.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/settings.hpp"
#include "duckdb/optimizer/optimizer.hpp"
#include "duckdb/main/prepared_statement_data.hpp"
#include "rls/bypass.hpp"
#include "rls/policy_persistence.hpp"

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
	// Every path that changes a policy or switches RLS on a table funnels through here: the four
	// management functions and both statement forms.

	// The validation below is only ever as good as the state it checks against: on a database whose
	// log has not been replayed into this instance, an existing policy of this name would read as
	// absent and be silently replaced instead of reported as a duplicate. QueryBegin already replays
	// before every query, so this is ordinarily a no-op - the memo it shares with QueryBegin costs
	// one comparison once nothing has moved - but Push should not have to trust that QueryBegin ran
	// first.
	RLSLoadPersistedPolicies(context, catalog_memo);
	string unreadable;
	if (RLSPolicyStore::Get(context).TryGetUnreadableLog(op.key.catalog, unreadable)) {
		throw InvalidInputException("%s", unreadable);
	}
	auto catalog = Catalog::GetCatalogEntry(context, Identifier(op.key.catalog));
	if (catalog) {
		op.catalog_oid = catalog->GetOid();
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

	// Written down before it is buffered, inside the caller's transaction, so that the file and the
	// in-memory store commit and roll back as one. A database that cannot hold a log - in memory, or
	// attached read-only - is skipped here and reported as unpersisted by rls_tables().
	RLSPersistOperation(context, op);
	pending.push_back(std::move(op));
}

bool RLSTransactionState::TryGetEnabledState(ClientContext &context, const RLSTableKey &key, RLSTableState &result) {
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
	// A database whose log could not be read has policies this build cannot see, so its tables are
	// refused rather than read unprotected - to a bypassing connection too, since nobody can say what
	// the log would have granted.
	string unreadable;
	if (log_unreadable && RLSPolicyStore::Get(context).TryGetUnreadableLog(key.catalog, unreadable)) {
		throw InvalidInputException("%s", unreadable);
	}
	if (may_bypass) {
		return false;
	}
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

//! Whether either optimizer setting would keep the enforcement pass from running.
static bool OptimizerWouldSkipRLS(ClientContext &context, bool &optimizer_off, bool &extension_off) {
	optimizer_off = !Settings::Get<EnableOptimizerSetting>(context);
	// DuckDB's own accessor rather than reaching into DBConfig::options: the set it reads is
	// database-wide and its lock is private, so going through the public API is both the only way
	// and the right one.
	extension_off = Optimizer::OptimizerDisabled(context, OptimizerType::EXTENSION);
	return optimizer_off || extension_off;
}

void RLSTransactionState::RefuseUnenforced(ClientContext &context, bool any_table_protected) {
	bool optimizer_off, extension_off;
	OptimizerWouldSkipRLS(context, optimizer_off, extension_off);

	// Putting the settings back before refusing is what keeps the session usable: the query that
	// would have run unprotected is the one that fails, and the next one runs normally. Both go
	// through the public setters, which take DBConfig's lock themselves - disabled_optimizers is
	// shared by every connection, and writing to it unsynchronized corrupts the heap rather than
	// merely racing. Clearing the whole list rather than one entry is the price of the public API,
	// and this is an error path.
	if (optimizer_off) {
		Settings::Set<EnableOptimizerSetting>(context, SetScope::SESSION, Value::BOOLEAN(true));
	}
	if (extension_off) {
		DBConfig::GetConfig(context).SetOptionByName(Identifier("disabled_optimizers"), Value(""));
	}

	auto setting_name =
	    optimizer_off ? "enable_optimizer" : (extension_off ? "disabled_optimizers" : "the optimizer setting");
	// With no table protected there is nothing the usual advice could name: what is at stake is the
	// policy log itself, which every connection is refused unfiltered access to regardless of what is
	// or is not enabled on any table. There is no ALTER TABLE that turns that off.
	auto advice = any_table_protected
	                  ? "; disable row-level security on every table it protects if the query really has to run "
	                    "unoptimized."
	                  : ". This database keeps a row-level security policy log, and the log is protected by that "
	                    "same pass, so there is nothing to disable to let the query run unoptimized.";
	throw PermissionException(
	    "row-level security is applied while the query is optimized, so running without the optimizer would run "
	    "without it. %s has been reset and the query refused%s",
	    setting_name, advice);
}

bool RLSTransactionState::EnforcementRequired(ClientContext &context, RLSPolicyStore &store,
                                              bool &tables_protected) {
	tables_protected = AnyTableProtected(context) && !may_bypass;
	// The log is enforced for every connection, bypassing or not, so it is a reason to refuse an
	// unoptimized query even when no table is enabled and even when this connection may bypass -
	// bypass answers "may this connection read protected tables unfiltered", not "does this database
	// have a log to protect".
	return tables_protected || store.HasReachablePolicyLog();
}

void RLSTransactionState::QueryBegin(ClientContext &context) {
	// Set ahead of everything else, so EnsureQueryBegun can tell whether this already ran for the
	// query in progress before doing anything else that only makes sense once.
	query_begun = true;
	// Ahead of everything else: a database whose policies are still on disk reads as a database with
	// no policies, and the question below - is anything protected - would answer no. Replaying here
	// is what puts a reopened database's policies in force for the first statement to touch it. The
	// memo is this connection's own, so a database this connection has already reconciled costs
	// nothing here beyond the one comparison, even though the store itself is shared and locked.
	RLSLoadPersistedPolicies(context, catalog_memo);
	enforcement_ran = false;
	// A check being installed or removed is the moment a value this connection set for itself for
	// rls_bypass stops meaning what it meant, in either direction: a leftover `true` would grant
	// bypass under a newly installed check that reads the setting, and a leftover `false` would deny
	// it under one that used to ignore the setting and no longer does. The installing thread cannot
	// safely reach into this connection's settings, so this is the first point after the change where
	// the connection itself can say so. Generation 0 on both sides means a database nobody ever
	// installed a check on never clears anything, so the ordinary SET rls_bypass path is untouched.
	auto &store = RLSPolicyStore::Get(context);
	log_unreadable = store.HasUnreadableLog();
	// After the reconcile above, which is what notices a rename: changes this transaction has not
	// committed yet follow it too, so its own queries keep seeing them under the new alias.
	if (!pending.empty()) {
		store.UpdateCatalogNames(pending);
	}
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
	if (!EnforcementRequired(context, store, protecting_anything)) {
		return;
	}
	bool optimizer_off, extension_off;
	if (!OptimizerWouldSkipRLS(context, optimizer_off, extension_off)) {
		return;
	}
	// Refusing here rather than waiting for OnFinalizePrepare is what gives the clear error for the
	// ordinary case, where the session turned the optimizer off itself and no race is involved.
	RefuseUnenforced(context, protecting_anything);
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
		// Planning stopped before it reached the optimizer, so there is no plan yet for the pass to
		// have run on. Binding the parameters re-plans, and comes back through here.
		return RebindQueryInfo::DO_NOT_REBIND;
	}
	// Asked again rather than read off the snapshot QueryBegin took: protecting_anything can itself go
	// stale, since another connection can commit enable_rls and a policy in the window between this
	// query's QueryBegin and its optimizer pass. Reading the snapshot here would let that race through
	// whenever extension optimizers are also disabled database-wide, because then nothing else asks.
	// may_bypass is read from the cache rather than asked again: it cannot change mid-query without
	// this being a different query, so re-deriving it would only repeat a settings lookup for no
	// different an answer.
	bool protected_now;
	if (!EnforcementRequired(context, RLSPolicyStore::Get(context), protected_now)) {
		return RebindQueryInfo::DO_NOT_REBIND;
	}
	// The plan exists and enforcement never saw it. Between QueryBegin and now, someone switched
	// extension optimizers off database-wide.
	RefuseUnenforced(context, protected_now);
	return RebindQueryInfo::DO_NOT_REBIND;
}

bool RLSTransactionState::CanRequestRebind() {
	return protecting_anything;
}

RebindQueryInfo RLSTransactionState::OnRebindPreparedStatement(ClientContext &, BindPreparedStatementCallbackInfo &,
                                                               RebindQueryInfo current_rebind) {
	return protecting_anything ? RebindQueryInfo::ATTEMPT_TO_REBIND : current_rebind;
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
	if (!operations.empty()) {
		RLSPolicyStore::Get(context).Apply(operations);
	}
	// Released after Apply, not before: the lock's whole job is to keep a second transaction from
	// validating against this instance's committed state until this one has actually landed in it.
	ReleasePolicyChange(context);
}

void RLSTransactionState::TransactionRollback(MetaTransaction &, ClientContext &context, optional_ptr<ErrorData>) {
	pending.clear();
	// The same release as TransactionCommit, so that a transaction which pushed a change and then
	// rolled back frees the next one to proceed. A connection destroyed mid-transaction is covered
	// without any destructor here: TransactionContext::~TransactionContext rolls back an active
	// transaction, which calls this like any other rollback would.
	ReleasePolicyChange(context);
}

} // namespace duckdb
