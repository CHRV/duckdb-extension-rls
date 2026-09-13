#pragma once

#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/common/atomic.hpp"
#include "duckdb/common/mutex.hpp"
#include "duckdb/common/unordered_map.hpp"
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

	//! Committed state of a table, whether or not RLS is enabled on it. Returns false when the
	//! table was never registered. Read through RLSTransactionState rather than directly, so that
	//! a transaction sees its own uncommitted changes.
	bool TryGetState(const RLSTableKey &key, RLSTableState &result);
	//! Snapshot of every registered table.
	vector<pair<RLSTableKey, RLSTableState>> List();
	//! Whether RLS is enabled on any table at all. Cheap on purpose: it is read once per query, to
	//! decide whether enforcement has anything to protect.
	bool HasEnabledTable() const;

	//! The question enforcement asks about authority; see rls/bypass.hpp. Held here because it is
	//! scoped exactly as the policies are - one database, unreachable from SQL, for the life of the
	//! instance - and read on every query, so it is an atomic rather than something guarded by
	//! store_lock.
	void SetBypassCheck(rls_bypass_check_t check);
	rls_bypass_check_t GetBypassCheck() const;

private:
	mutex store_lock;
	unordered_map<RLSTableKey, RLSTableState, RLSTableKeyHash> tables;
	atomic<idx_t> enabled_tables {0};
	atomic<rls_bypass_check_t> bypass_check {RLSBypassFromSetting};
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
