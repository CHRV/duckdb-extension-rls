#pragma once

#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/common/atomic.hpp"
#include "duckdb/common/mutex.hpp"
#include "duckdb/common/unordered_map.hpp"
#include "duckdb/common/unordered_set.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/planner/expression.hpp"
#include "duckdb/storage/object_cache.hpp"
#include "rls/bypass.hpp"

namespace duckdb {

//! The command a policy applies to, mirroring PostgreSQL's CREATE POLICY ... FOR <cmd>.
enum class RLSCommand : uint8_t { ALL, SELECT, INSERT, UPDATE, DELETE };

string RLSCommandToString(RLSCommand command);
//! Throws a BinderException when the string is not a valid command name.
RLSCommand RLSCommandFromString(const string &name);

struct RLSPolicy {
	string name;
	//! The USING expression: rows for which this evaluates to true are visible.
	string using_expr;
	//! The WITH CHECK expression, empty when the policy has none.
	string check_expr;
	//! Permissive policies are OR-ed together, restrictive policies are AND-ed on top.
	bool permissive = true;
	RLSCommand command = RLSCommand::ALL;
	//! True when using_expr contains a subquery. Such a policy cannot be applied by injecting an
	//! expression into the plan, and is instead applied by replacing the scan with a sub-plan.
	bool has_subquery = false;
	//! The same for check_expr, which is applied by replacing the write's source with a sub-plan.
	bool check_has_subquery = false;

	bool AppliesTo(RLSCommand current) const {
		return command == RLSCommand::ALL || command == current;
	}
	//! What a row being written has to satisfy. A policy with no WITH CHECK falls back to its USING
	//! expression, as in PostgreSQL, so that a policy cannot write rows it would then hide.
	const string &CheckExpression() const {
		return check_expr.empty() ? using_expr : check_expr;
	}
	bool CheckHasSubquery() const {
		return check_expr.empty() ? has_subquery : check_has_subquery;
	}
};

//! Fully qualified identity of a table. The catalog name is part of the key so that
//! same-named tables in different attached databases never share policies.
struct RLSTableKey {
	string catalog;
	string schema;
	string table;

	bool operator==(const RLSTableKey &other) const {
		return catalog == other.catalog && schema == other.schema && table == other.table;
	}
	string ToString() const {
		return catalog + "." + schema + "." + table;
	}
};

struct RLSTableKeyHash {
	size_t operator()(const RLSTableKey &key) const {
		return std::hash<string>()(key.catalog) ^ (std::hash<string>()(key.schema) << 1) ^
		       (std::hash<string>()(key.table) << 2);
	}
};

struct RLSTableState {
	bool enabled = false;
	vector<RLSPolicy> policies;
};

enum class RLSOperationType : uint8_t { ENABLE_TABLE, DISABLE_TABLE, ADD_POLICY, DROP_POLICY };

struct RLSOperation {
	RLSOperationType type;
	RLSTableKey key;
	//! Oid of the database key.catalog named when the operation was made. The alias can move before
	//! the operation lands - ALTER DATABASE ... SET ALIAS TO, from any connection - and the oid is
	//! what lets the store file it under whatever that database is called by then.
	idx_t catalog_oid = DConstants::INVALID_INDEX;
	//! Set for ADD_POLICY.
	RLSPolicy policy;
	//! Set for DROP_POLICY.
	string policy_name;
};

//! Applies one operation to a table state. Tolerant on purpose - validation belongs to
//! RLSTransactionState::Push, and by commit time an operation has to land rather than throw
//! halfway through a batch.
void ApplyRLSOperation(RLSTableState &state, const RLSOperation &operation);

//! Authoritative, in-memory policy catalog. Lives in the DatabaseInstance object cache, so it is
//! scoped to a single database and cannot be reached or tampered with through SQL - the only way in
//! is the registered management functions.
class RLSPolicyStore : public ObjectCacheEntry {
public:
	static constexpr const char *CACHE_KEY = "rls_policy_store";

	static string ObjectType() {
		return CACHE_KEY;
	}
	string GetObjectType() override {
		return ObjectType();
	}

	//! An invalid index means "never evict me". DuckDB 2.0 turned the object cache into an LRU with
	//! a memory budget, and this entry is not a cache: evicting it would not cost a recomputation,
	//! it would drop every policy in the database. RLSPolicyStore::Get would then hand back a fresh
	//! empty store, TryGetEnabledState would report every table unprotected, and enforcement would
	//! silently stop. Opting out is what keeps the store authoritative.
	optional_idx GetEstimatedCacheMemory() const override {
		return optional_idx();
	}

	static RLSPolicyStore &Get(ClientContext &context);
	static RLSPolicyStore &Get(DatabaseInstance &db);

	//! Commits a batch of operations atomically. Called from RLSTransactionState on COMMIT.
	void Apply(const vector<RLSOperation> &operations);
	//! Points each operation's key at the alias the store currently files its database under, so a
	//! transaction's pending changes follow a rename the same way committed ones do, and drops the
	//! ones whose database has since been replaced under its alias.
	void UpdateCatalogNames(vector<RLSOperation> &operations);

	//! Committed state of a table, whether or not RLS is enabled on it. Returns false when the
	//! table was never registered. Read through RLSTransactionState rather than directly, so that
	//! a transaction sees its own uncommitted changes.
	bool TryGetState(const RLSTableKey &key, RLSTableState &result);
	//! Snapshot of every registered table.
	vector<pair<RLSTableKey, RLSTableState>> List();
	//! Whether RLS is enabled on any table at all. Cheap on purpose: it is read once per query, to
	//! decide whether enforcement has anything to protect.
	bool HasEnabledTable() const;

	//! Whether the persisted log of the attached database with this oid has already been replayed
	//! into this instance. Keyed by oid rather than by name, because a database detached and
	//! replaced by another under the same alias is a different database and has to be read again.
	bool CatalogLoaded(idx_t oid);
	//! Records that it has, and the sequence number the next appended operation should carry.
	void MarkCatalogLoaded(idx_t oid, int64_t next_sequence);
	//! Records that this database's log exists but could not be read, and why. Its tables are then
	//! refused to every query rather than read unprotected, while queries that touch nothing in it -
	//! DETACH included - keep working. Cleared by the next successful load.
	void MarkLogUnreadable(idx_t oid, string reason);
	//! Whether the database currently attached as `catalog` has a log that could not be read, and if
	//! so why. Cheap while no log is unreadable, which is the case on every scan of a healthy instance.
	bool TryGetUnreadableLog(const string &catalog, string &reason);
	bool HasUnreadableLog() const;
	bool IsLogUnreadable(idx_t oid);
	//! Reserves `count` consecutive sequence numbers for operations about to be appended to that
	//! database's log, and returns the first of them.
	int64_t ReserveLogSequence(idx_t oid, idx_t count);

	//! Reconciles `tables`, which is keyed by alias, against which database that alias currently
	//! names. An alias can move in either direction since the last time this was asked: the database
	//! it named can have been detached and a different one attached in its place, or the database
	//! that still holds the alias can have been renamed to a different one with
	//! ALTER DATABASE ... SET ALIAS TO. Only the second case means the entries recorded under the
	//! alias are still about the right database, so this tells the two apart and either drops or
	//! re-keys accordingly. Called once per query per attached database, from RLSLoadPersistedPolicies,
	//! before anything asks whether a table under that alias is protected.
	void SyncCatalogIdentity(const string &name, idx_t oid);

	//! The question enforcement asks about authority; see rls/bypass.hpp. Held here because it is
	//! scoped exactly as the policies are - one database, unreachable from SQL, for the life of the
	//! instance - and read on every query, so it is an atomic rather than something guarded by
	//! store_lock.
	void SetBypassCheck(rls_bypass_check_t check);
	//! The check the embedder installed, or nullptr when none is and the default answers.
	rls_bypass_check_t GetBypassCheck() const;
	//! Whether no embedder check is installed. Read off the null pointer rather than by comparing the
	//! check against &RLSBypassFromSetting: identical-code folding (--icf=all, /OPT:ICF) is allowed to
	//! give two distinct functions the same address, so an embedder's check that compiled to the same
	//! instructions could otherwise read back as "no check installed".
	bool BypassCheckIsDefault() const;
	//! Bumped every time SetBypassCheck runs, so a connection can tell whether the check it last
	//! checked against is still the one in force. See bypass_check_generation below and
	//! RLSForgetSessionBypassSetting.
	idx_t GetBypassCheckGeneration() const;

	//! Taken by the first policy change a transaction makes and held until it commits or rolls back.
	//! Without it two transactions each validate against their own snapshot, both pass a uniqueness
	//! check only one of them can keep, and the loser is told its policy was created while the winner's
	//! silently replaced it - which is the fail-open direction when the loser's was the restrictive one.
	//! Re-checking at commit time cannot work: TransactionCommit runs after the transaction has already
	//! committed, so there is nothing left to refuse. This refuses rather than waits, because waiting
	//! would block inside a table function while the caller holds DuckDB transaction locks.
	bool TryBeginPolicyChange();
	void EndPolicyChange();

	//! Records that this instance has seen a policy log on disk, whether by finding one at load time
	//! or by creating one to append to. Called from policy_persistence.cpp, which is the only code
	//! that ever finds or creates the log.
	void MarkPolicyLogReachable();
	//! Whether this instance has ever seen a policy log for the database it is scoped to. A database
	//! with a reachable log has something for enforcement to protect even when no table is currently
	//! enabled: the log itself, which every connection - bypassing or not - is refused unfiltered
	//! access to, so a query that would run with the optimizer switched off has to be refused too.
	bool HasReachablePolicyLog() const;

private:
	//! Recomputes enabled_tables from scratch. Requires store_lock to already be held: it walks
	//! `tables`, which is only ever safe to read under that lock. Factored out of Apply so that
	//! SyncCatalogIdentity can keep the count right after it purges or re-keys entries too, without
	//! duplicating the walk.
	void RecomputeEnabledTables();
	//! The key `operation` belongs under now: its own, with the catalog replaced by the alias its
	//! database is currently filed under when the store knows it. False when that database has been
	//! replaced under its alias, so the operation belongs to nothing still attached. Requires
	//! store_lock.
	bool CurrentKey(const RLSOperation &operation, RLSTableKey &key) const;
	//! Removes every entry recorded under `catalog` and returns them. Requires store_lock.
	vector<pair<RLSTableKey, RLSTableState>> ExtractCatalog(const string &catalog);

	mutex store_lock;
	unordered_map<RLSTableKey, RLSTableState, RLSTableKeyHash> tables;
	//! Oid of every attached database whose log has been replayed, mapped to the next sequence
	//! number for it. Guarded by store_lock, like the policies it is bookkeeping for.
	unordered_map<idx_t, int64_t> loaded_catalogs;
	//! Oid of every database whose log could not be read, mapped to why. Guarded by store_lock;
	//! unreadable_count mirrors its size so the scan path can skip the lock while it is empty.
	unordered_map<idx_t, string> unreadable_logs;
	atomic<idx_t> unreadable_count {0};
	//! Which database each catalog alias currently names, and the alias each database currently
	//! answers to. `tables` is keyed by the alias, because that is what a query names a table by - but
	//! an alias is a property of this session, not of the file, and it moves in both directions: a
	//! database can be detached and another attached in its place, and a database can be renamed with
	//! ALTER DATABASE ... SET ALIAS TO. Keeping both directions is what lets SyncCatalogIdentity tell
	//! those two apart, since only one of them means the policies recorded under the alias are still
	//! the right ones.
	unordered_map<string, idx_t> oid_by_catalog_name;
	unordered_map<idx_t, string> catalog_name_by_oid;
	//! Oids SyncCatalogIdentity dropped because another database took their alias. An operation
	//! made against one of them must not land under that alias, which now names someone else.
	unordered_set<idx_t> replaced_oids;
	atomic<idx_t> enabled_tables {0};
	//! nullptr until an embedder installs a check; see BypassCheckIsDefault.
	atomic<rls_bypass_check_t> bypass_check {nullptr};
	//! Incremented every time SetBypassCheck runs. A connection compares this against the value it
	//! last saw to notice that the check has changed - installed, removed or swapped for another -
	//! since it last asked, which is the signal it uses to forget an rls_bypass value it set for
	//! itself before that point: see RLSForgetSessionBypassSetting. Starts at zero, so a database
	//! nobody ever calls SetBypassCheck on never asks any connection to forget anything.
	atomic<idx_t> bypass_check_generation {0};
	//! Guards the window between a policy change validating against this instance's own snapshot and
	//! that change committing. See TryBeginPolicyChange.
	atomic<bool> policy_change_in_progress {false};
	//! Monotone for the life of the instance: never cleared, not on DETACH and not when the
	//! transaction that created a log rolls back. Clearing it on rollback would need to distinguish
	//! "this instance's only sighting of a log was undone" from "some other transaction also saw one
	//! and committed", which is not information this flag keeps; erring towards "there is a log to
	//! protect" is the fail-closed direction, and the only cost of being wrong is that a query cannot
	//! run unoptimized on a database that, it turns out, never kept one after all.
	atomic<bool> policy_log_reachable {false};
};

//! Resolves a user-supplied table reference to a canonical key, throwing if the table does not
//! exist. Accepts "table", "schema.table" and "db.schema.table".
RLSTableKey ResolveRLSTableKey(ClientContext &context, const string &qualified_name);
RLSTableKey ResolveRLSTableKey(ClientContext &context, const string &schema, const string &table);
//! Key for an already-resolved catalog entry.
RLSTableKey RLSTableKeyFor(const TableCatalogEntry &entry);

struct BoundRLSExpression {
	unique_ptr<Expression> expression;
	bool has_subquery = false;
	//! Logical table column index for each binding index used inside the expression: a
	//! BoundColumnRefExpression with binding.column_index == k reads logical column
	//! referenced_columns[k]. The binder numbers bindings in order of first reference rather than
	//! by column position, so this mapping is the only reliable way back to the table columns.
	//! Logical rather than physical because that is the space a table's columns are named in, and
	//! the one a table scan identifies its own columns in.
	vector<idx_t> referenced_columns;
};

//! Parses and binds a policy expression against the given table's columns. Throws on any failure,
//! which is what keeps a malformed policy from silently disabling row filtering.
//!
//! A bound subquery cannot be executed where the optimizer injects it - the binder flattens
//! subqueries and has already finished by then - so `allow_subqueries` decides whether one is
//! reported on the result for the caller to handle, or refused outright. The read path handles it
//! by replacing the scan with a sub-plan; every other caller refuses.
BoundRLSExpression BindRLSExpression(ClientContext &context, const string &expression, const string &table_alias,
                                     const ColumnList &columns, bool allow_subqueries = false);

} // namespace duckdb
