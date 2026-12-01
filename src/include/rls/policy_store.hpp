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

//! Fully qualified identity of a table. The database is identified by its catalog oid rather than by
//! the alias it is attached under: an alias moves - ALTER DATABASE ... SET ALIAS TO, or a DETACH and
//! a different database attached in its place - while an oid names one attached database for as long
//! as it is attached, and DatabaseManager::NextOid never hands it out again.
struct RLSTableKey {
	idx_t catalog_oid = DConstants::INVALID_INDEX;
	string schema;
	string table;

	bool operator==(const RLSTableKey &other) const {
		return catalog_oid == other.catalog_oid && schema == other.schema && table == other.table;
	}
};

struct RLSTableKeyHash {
	size_t operator()(const RLSTableKey &key) const {
		return std::hash<idx_t>()(key.catalog_oid) ^ (std::hash<string>()(key.schema) << 1) ^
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
	//! Set for ADD_POLICY.
	RLSPolicy policy;
	//! Set for DROP_POLICY.
	string policy_name;
};

//! A protected table renamed by a committed transaction, remembered by the catalog oid of the table
//! itself. See RLSPolicyStore::TryGetState.
struct RLSRename {
	RLSTableKey from;
	RLSTableKey to;
	idx_t table_oid = DConstants::INVALID_INDEX;
};

//! A protected table dropped by a committed transaction, remembered by the catalog oid of the table
//! itself. See RLSPolicyStore::TryGetState.
struct RLSDroppedTable {
	RLSTableKey key;
	idx_t table_oid = DConstants::INVALID_INDEX;
};

//! A table a transaction writes to or changes the row-level security of, by name and by the catalog
//! oid of the table itself, which an ALTER - a rename included - keeps.
struct RLSTableTarget {
	RLSTableKey key;
	idx_t table_oid = DConstants::INVALID_INDEX;

	bool SameTable(const RLSTableTarget &other) const {
		if (key.catalog_oid != other.key.catalog_oid) {
			return false;
		}
		if (table_oid != DConstants::INVALID_INDEX && table_oid == other.table_oid) {
			return true;
		}
		return key == other.key;
	}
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

	//! Commits a batch of operations atomically, with the renames that moved policies across in
	//! that transaction and the protected tables it dropped. Called from RLSTransactionState on
	//! COMMIT.
	void Apply(const vector<RLSOperation> &operations, const vector<RLSRename> &renames = {},
	           const vector<RLSDroppedTable> &drops = {});

	//! Committed state of a table, whether or not RLS is enabled on it. Returns false when the
	//! table was never registered. Read through RLSTransactionState rather than directly, so that
	//! a transaction sees its own uncommitted changes.
	//!
	//! The catalog is versioned and this store is not: a transaction that began before a rename
	//! committed still finds the table under its old name, where its policies no longer are. Given
	//! the catalog oid of the table it found, a name renamed away leads to the name the policies
	//! were filed under - deny-all if nothing is there - while a different table created under the
	//! old name since, which has an oid of its own, finds the name free.
	bool TryGetState(const RLSTableKey &key, RLSTableState &result, idx_t table_oid = DConstants::INVALID_INDEX);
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
	//! Held for the whole of a replay, so that one database's log is replayed once: a second replay
	//! from an older snapshot would undo policy changes committed in between.
	unique_lock<mutex> LockCatalogLoads();
	//! Records a database that has no log to replay, so that ForgetDetachedDatabases knows of it.
	void NoteDatabase(idx_t oid);
	//! How many databases the store keeps anything for. Cheap, so that it can be compared with the
	//! number attached on every query.
	idx_t KnownDatabaseCount() const;
	//! Forgets everything kept for the databases that have been detached. An oid is never handed out
	//! again, so nothing can reach their policies any more, and leaving them would keep
	//! HasEnabledTable true with nothing left to protect.
	void ForgetDetachedDatabases(ClientContext &context);
	//! Records that this database's log exists but could not be read, and why. Its tables are then
	//! refused to every query rather than read unprotected, while queries that touch nothing in it -
	//! DETACH included - keep working. Cleared by the next successful load.
	void MarkLogUnreadable(idx_t oid, string reason);
	//! Whether this database has a log that could not be read, and if so why. Cheap while no log is
	//! unreadable, which is the case on every scan of a healthy instance.
	bool TryGetUnreadableLog(idx_t oid, string &reason);
	//! Reserves the next sequence number for an operation about to be appended to that database's log.
	int64_t ReserveLogSequence(idx_t oid);

	//! The question enforcement asks about authority; see rls/bypass.hpp. Held here because it is
	//! scoped exactly as the policies are - one database, unreachable from SQL, for the life of the
	//! instance - and read on every query, so it is an atomic rather than something guarded by
	//! store_lock.
	void SetBypassCheck(rls_bypass_check_t check);
	//! The check the embedder installed, or nullptr when none is and the default answers.
	rls_bypass_check_t GetBypassCheck() const;
	//! Whether no embedder check is installed, read off the null pointer: see RLSBypassCheckIsDefault
	//! in rls/bypass.hpp for why not by comparing function pointers.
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
	//! Also lifts every mark ProtectRenamedTo set: whoever set one held the policy change, and it is
	//! over, committed or rolled back.
	void EndPolicyChange();
	//! A protected table is being renamed to this name by the transaction holding the policy change.
	//! TransactionCommit runs after the storage commit, so between the two another connection can
	//! already see the table under its new name while its policies are still filed under the old one;
	//! until Apply lands, the name reads as enabled with no policy - deny-all - for everyone. The
	//! renaming transaction sees its own pending operations on top, which give the real state.
	void ProtectRenamedTo(const RLSTableKey &key);

	//! A write and a change to a table's row-level security, made by two transactions that are both
	//! open, conflict, as DuckDB has a write conflict with an ALTER TABLE made by another transaction:
	//! the write was planned against the policies one of them commits over, and its rows would land
	//! after that commit unchecked by them. Neither waits for the other; the second to come is refused
	//! with a TransactionException, as DuckDB refuses a conflicting transaction, and can be retried
	//! once the first has committed or rolled back. Transactions are told apart by connection id.
	//!
	//! Registers `writer` as writing to `target` until ReleaseWrites. Throws when another connection
	//! holds an uncommitted change to its row-level security.
	void RegisterWrite(const RLSTableTarget &target, idx_t writer);
	//! The same for a write whose tables are not known, only its database: a prepared statement run
	//! without being planned again. It conflicts with a change to any table of that database.
	void RegisterDatabaseWrite(idx_t catalog_oid, idx_t writer);
	//! Forgets what `writer` registered, at the end of its transaction.
	void ReleaseWrites(idx_t writer);
	//! Marks `target` as having its row-level security changed by `changer`, which holds the policy
	//! change, until EndPolicyChange. Throws when another connection has an uncommitted write to it.
	void MarkPolicyChange(const RLSTableTarget &target, idx_t changer);

	//! Records that this instance has seen a policy log on disk, whether by finding one at load time
	//! or by creating one to append to. Called from policy_persistence.cpp, which is the only code
	//! that ever finds or creates the log.
	void MarkPolicyLogReachable();
	//! Whether this instance has ever seen a policy log for the database it is scoped to. A database
	//! with a reachable log has something for enforcement to protect even when no table is currently
	//! enabled: the log itself, which every connection - bypassing or not - is refused unfiltered
	//! access to, so a plan the enforcement pass never saw has to be refused too.
	bool HasReachablePolicyLog() const;

private:
	//! Recomputes enabled_tables from scratch. Requires store_lock to already be held: it walks
	//! `tables`, which is only ever safe to read under that lock.
	void RecomputeEnabledTables();
	//! Refreshes known_count. Requires store_lock to already be held.
	void UpdateKnownCount();

	mutex store_lock;
	//! See LockCatalogLoads. Never taken while store_lock is held.
	mutex load_lock;
	unordered_map<RLSTableKey, RLSTableState, RLSTableKeyHash> tables;
	//! Oid of every attached database whose log has been replayed, or that has none to replay, mapped
	//! to the next sequence number for it. Guarded by store_lock, like the policies it is bookkeeping
	//! for.
	unordered_map<idx_t, int64_t> loaded_catalogs;
	//! Oid of every database whose log could not be read, mapped to why. Guarded by store_lock;
	//! unreadable_count mirrors its size so the scan path can skip the lock while it is empty.
	unordered_map<idx_t, string> unreadable_logs;
	atomic<idx_t> unreadable_count {0};
	//! loaded_catalogs plus unreadable_logs, which never share an oid: see KnownDatabaseCount.
	atomic<idx_t> known_count {0};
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
	//! See ProtectRenamedTo. Guarded by store_lock.
	vector<RLSTableKey> renamed_to;
	//! See RegisterWrite. Guarded by store_lock; an entry per table and connection.
	vector<pair<RLSTableTarget, idx_t>> writes;
	//! See RegisterDatabaseWrite. Guarded by store_lock; catalog oid and connection.
	vector<pair<idx_t, idx_t>> database_writes;
	//! See MarkPolicyChange. Guarded by store_lock, and emptied by EndPolicyChange, which runs after
	//! Apply: until the change is in the store, a write planned against the store would miss it.
	vector<RLSTableTarget> changing;
	idx_t changing_connection = DConstants::INVALID_INDEX;
	//! See TryGetState. Guarded by store_lock; an entry goes once anything is filed under its old name
	//! again.
	vector<RLSRename> renamed_away;
	//! See TryGetState. Guarded by store_lock. Never pruned: an oid is not handed out again within
	//! the instance, so an entry can only ever match the table that was dropped, and there is one per
	//! protected table dropped.
	vector<RLSDroppedTable> dropped;
	//! Monotone for the life of the instance: never cleared, not on DETACH and not when the
	//! transaction that created a log rolls back. Clearing it on rollback would need to distinguish
	//! "this instance's only sighting of a log was undone" from "some other transaction also saw one
	//! and committed", which is not information this flag keeps; erring towards "there is a log to
	//! protect" is the fail-closed direction, and the only cost of being wrong is that OnFinalizePrepare
	//! keeps checking plans on a database that, it turns out, never kept one after all.
	atomic<bool> policy_log_reachable {false};
};

//! Resolves a user-supplied table reference to a canonical key, throwing if the table does not
//! exist. Accepts "table", "schema.table" and "db.schema.table".
RLSTableKey ResolveRLSTableKey(ClientContext &context, const string &qualified_name);
RLSTableKey ResolveRLSTableKey(ClientContext &context, const string &schema, const string &table);
//! Key for an already-resolved catalog entry.
RLSTableKey RLSTableKeyFor(TableCatalogEntry &entry);
//! The attached database whose catalog has this oid, or nothing once it has been detached.
shared_ptr<AttachedDatabase> RLSFindDatabase(ClientContext &context, idx_t catalog_oid);
//! "database.schema.table" for messages, with the alias the database is attached under right now.
string RLSTableKeyName(ClientContext &context, const RLSTableKey &key);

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
//! A bound subquery cannot be injected into a plan the binder has finished with - the binder is what
//! plans subqueries into joins - so `allow_subqueries` decides whether one is
//! reported on the result for the caller to handle, or refused outright. The read path handles it
//! by replacing the scan with a sub-plan; every other caller refuses.
BoundRLSExpression BindRLSExpression(ClientContext &context, const string &expression, const string &table_alias,
                                     const ColumnList &columns, bool allow_subqueries = false);

} // namespace duckdb
