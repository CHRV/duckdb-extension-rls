#include "rls/policy_store.hpp"

#include <algorithm>

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/catalog/catalog_entry/schema_catalog_entry.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/exception/transaction_exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/attached_database.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/database_manager.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/qualified_name.hpp"
#include "duckdb/planner/binder.hpp"
#include "duckdb/planner/expression/bound_cast_expression.hpp"
#include "duckdb/planner/expression_binder.hpp"
#include "rls/policy_qualify.hpp"

namespace duckdb {

string RLSCommandToString(RLSCommand command) {
	switch (command) {
	case RLSCommand::ALL:
		return "ALL";
	case RLSCommand::SELECT:
		return "SELECT";
	case RLSCommand::INSERT:
		return "INSERT";
	case RLSCommand::UPDATE:
		return "UPDATE";
	case RLSCommand::DELETE:
		return "DELETE";
	default:
		throw InternalException("Unknown RLSCommand");
	}
}

RLSCommand RLSCommandFromString(const string &name) {
	auto upper = StringUtil::Upper(name);
	if (upper == "ALL") {
		return RLSCommand::ALL;
	}
	if (upper == "SELECT") {
		return RLSCommand::SELECT;
	}
	if (upper == "INSERT") {
		return RLSCommand::INSERT;
	}
	if (upper == "UPDATE") {
		return RLSCommand::UPDATE;
	}
	if (upper == "DELETE") {
		return RLSCommand::DELETE;
	}
	throw BinderException("Invalid RLS policy command '%s', expected one of ALL, SELECT, INSERT, UPDATE, DELETE", name);
}

RLSPolicyStore &RLSPolicyStore::Get(DatabaseInstance &db) {
	auto store = db.GetObjectCache().GetOrCreate<RLSPolicyStore>(RLSPolicyStore::CACHE_KEY);
	if (!store) {
		throw InternalException("Failed to obtain the RLS policy store");
	}
	return *store;
}

RLSPolicyStore &RLSPolicyStore::Get(ClientContext &context) {
	return Get(DatabaseInstance::GetDatabase(context));
}

void ApplyRLSOperation(RLSTableState &state, const RLSOperation &operation) {
	switch (operation.type) {
	case RLSOperationType::ENABLE_TABLE:
		state.enabled = true;
		return;
	case RLSOperationType::DISABLE_TABLE:
		state.enabled = false;
		return;
	case RLSOperationType::ADD_POLICY:
		for (auto &existing : state.policies) {
			if (StringUtil::CIEquals(existing.name, operation.policy.name)) {
				existing = operation.policy;
				return;
			}
		}
		state.policies.push_back(operation.policy);
		return;
	case RLSOperationType::DROP_POLICY:
		for (auto it = state.policies.begin(); it != state.policies.end(); it++) {
			if (StringUtil::CIEquals(it->name, operation.policy_name)) {
				state.policies.erase(it);
				return;
			}
		}
		return;
	default:
		throw InternalException("Unknown RLS operation");
	}
}

void RLSPolicyStore::RecomputeEnabledTables() {
	idx_t enabled = 0;
	for (auto &entry : tables) {
		if (entry.second.enabled) {
			enabled++;
		}
	}
	enabled_tables = enabled;
}

void RLSPolicyStore::Apply(const vector<RLSOperation> &operations, const vector<RLSRename> &renames,
                           const vector<RLSDroppedTable> &drops) {
	lock_guard<mutex> guard(store_lock);
	for (auto &drop : drops) {
		dropped.push_back(drop);
	}
	for (auto &operation : operations) {
		renamed_away.erase(std::remove_if(renamed_away.begin(), renamed_away.end(),
		                                  [&](const RLSRename &rename) { return rename.from == operation.key; }),
		                   renamed_away.end());
	}
	for (auto &rename : renames) {
		renamed_away.push_back(rename);
	}
	// Applied to copies first, and swapped in only once every operation in the batch has landed. The
	// caller has already emptied its pending list by the time this runs, so there is nothing to retry
	// with: an operation that threw halfway through would leave the store holding half a transaction
	// for good. ApplyRLSOperation throws for an operation type it does not recognise, which nothing
	// produces today and which a fifth enumerator would.
	unordered_map<RLSTableKey, RLSTableState, RLSTableKeyHash> updated;
	for (auto &operation : operations) {
		auto entry = updated.find(operation.key);
		if (entry == updated.end()) {
			RLSTableState state;
			auto existing = tables.find(operation.key);
			if (existing != tables.end()) {
				state = existing->second;
			}
			entry = updated.emplace(operation.key, std::move(state)).first;
		}
		ApplyRLSOperation(entry->second, operation);
	}
	for (auto &entry : updated) {
		tables[entry.first] = std::move(entry.second);
	}
	RecomputeEnabledTables();
}

bool RLSPolicyStore::HasEnabledTable() const {
	return enabled_tables > 0;
}

bool RLSPolicyStore::CatalogLoaded(idx_t oid) {
	lock_guard<mutex> guard(store_lock);
	return loaded_catalogs.find(oid) != loaded_catalogs.end();
}

unique_lock<mutex> RLSPolicyStore::LockCatalogLoads() {
	return unique_lock<mutex>(load_lock);
}

void RLSPolicyStore::MarkCatalogLoaded(idx_t oid, int64_t next_sequence) {
	lock_guard<mutex> guard(store_lock);
	// A fresh entry starts at 0, which next_sequence never goes below.
	auto &next = loaded_catalogs[oid];
	next = MaxValue<int64_t>(next, next_sequence);
	unreadable_logs.erase(oid);
	unreadable_count = unreadable_logs.size();
	UpdateKnownCount();
}

void RLSPolicyStore::MarkLogUnreadable(idx_t oid, string reason) {
	lock_guard<mutex> guard(store_lock);
	unreadable_logs[oid] = std::move(reason);
	unreadable_count = unreadable_logs.size();
	UpdateKnownCount();
}

bool RLSPolicyStore::TryGetUnreadableLog(idx_t oid, string &reason) {
	if (unreadable_count == 0) {
		return false;
	}
	lock_guard<mutex> guard(store_lock);
	auto entry = unreadable_logs.find(oid);
	if (entry == unreadable_logs.end()) {
		return false;
	}
	reason = entry->second;
	return true;
}

void RLSPolicyStore::NoteDatabase(idx_t oid) {
	lock_guard<mutex> guard(store_lock);
	loaded_catalogs.emplace(oid, 0);
	UpdateKnownCount();
}

idx_t RLSPolicyStore::KnownDatabaseCount() const {
	return known_count;
}

void RLSPolicyStore::ForgetDetachedDatabases(ClientContext &context) {
	// The known databases are listed before the attached ones: one attached in between is not on the
	// first list, so it cannot be taken for one that was detached.
	vector<idx_t> known;
	{
		lock_guard<mutex> guard(store_lock);
		for (auto &entry : loaded_catalogs) {
			known.push_back(entry.first);
		}
		for (auto &entry : unreadable_logs) {
			known.push_back(entry.first);
		}
	}
	unordered_set<idx_t> attached;
	for (auto &database : DatabaseManager::Get(context).GetDatabases(context)) {
		attached.insert(database->GetCatalog().GetOid());
	}
	unordered_set<idx_t> detached;
	for (auto oid : known) {
		if (attached.count(oid) == 0) {
			detached.insert(oid);
		}
	}
	if (detached.empty()) {
		return;
	}
	lock_guard<mutex> guard(store_lock);
	for (auto entry = tables.begin(); entry != tables.end();) {
		if (detached.count(entry->first.catalog_oid) > 0) {
			entry = tables.erase(entry);
		} else {
			++entry;
		}
	}
	for (auto oid : detached) {
		loaded_catalogs.erase(oid);
		unreadable_logs.erase(oid);
	}
	unreadable_count = unreadable_logs.size();
	UpdateKnownCount();
	RecomputeEnabledTables();
}

void RLSPolicyStore::UpdateKnownCount() {
	known_count = loaded_catalogs.size() + unreadable_logs.size();
}

int64_t RLSPolicyStore::ReserveLogSequence(idx_t oid) {
	lock_guard<mutex> guard(store_lock);
	auto &next = loaded_catalogs[oid];
	// ReadLog refuses a log whose rows leave no number above them, so this is reached only by a log
	// that has handed out every other one. Refused rather than wrapped round: a number below the
	// ones already written would be replayed before them, and the change undone at the next open.
	if (next == NumericLimits<int64_t>::Maximum()) {
		throw InvalidInputException("the row-level security policy log of this database has no sequence number "
		                            "left to give a new policy change");
	}
	auto sequence = next++;
	UpdateKnownCount();
	return sequence;
}

void RLSPolicyStore::SetBypassCheck(rls_bypass_check_t check) {
	bypass_check = check;
	// Bumped unconditionally, including when the new check is the same pointer as the old one: what
	// matters to a connection deciding whether to forget its own setting is whether this ran again,
	// not whether the answer actually changed.
	bypass_check_generation++;
}

rls_bypass_check_t RLSPolicyStore::GetBypassCheck() const {
	return bypass_check;
}

bool RLSPolicyStore::BypassCheckIsDefault() const {
	return bypass_check.load() == nullptr;
}

idx_t RLSPolicyStore::GetBypassCheckGeneration() const {
	return bypass_check_generation;
}

bool RLSPolicyStore::TryBeginPolicyChange() {
	bool expected = false;
	return policy_change_in_progress.compare_exchange_strong(expected, true);
}

void RLSPolicyStore::EndPolicyChange() {
	{
		lock_guard<mutex> guard(store_lock);
		renamed_to.clear();
		changing.clear();
		changing_connection = DConstants::INVALID_INDEX;
	}
	policy_change_in_progress = false;
}

void RLSPolicyStore::RegisterWrite(const RLSTableTarget &target, idx_t writer) {
	lock_guard<mutex> guard(store_lock);
	if (changing_connection != writer) {
		for (auto &changed : changing) {
			if (changed.SameTable(target)) {
				throw TransactionException(
				    "Transaction conflict: cannot write to table \"%s\": another transaction is changing its "
				    "row-level security and has not committed yet. Retry once it has committed or rolled back.",
				    target.key.table);
			}
		}
	}
	for (auto &write : writes) {
		if (write.second == writer && write.first.SameTable(target)) {
			return;
		}
	}
	writes.emplace_back(target, writer);
}

void RLSPolicyStore::RegisterDatabaseWrite(idx_t catalog_oid, idx_t writer) {
	lock_guard<mutex> guard(store_lock);
	if (changing_connection != writer) {
		for (auto &changed : changing) {
			if (changed.key.catalog_oid == catalog_oid) {
				throw TransactionException(
				    "Transaction conflict: cannot write to table \"%s\": another transaction is changing its "
				    "row-level security and has not committed yet. Retry once it has committed or rolled back.",
				    changed.key.table);
			}
		}
	}
	for (auto &write : database_writes) {
		if (write.first == catalog_oid && write.second == writer) {
			return;
		}
	}
	database_writes.emplace_back(catalog_oid, writer);
}

void RLSPolicyStore::ReleaseWrites(idx_t writer) {
	lock_guard<mutex> guard(store_lock);
	writes.erase(std::remove_if(writes.begin(), writes.end(),
	                            [&](const pair<RLSTableTarget, idx_t> &write) { return write.second == writer; }),
	             writes.end());
	database_writes.erase(std::remove_if(database_writes.begin(), database_writes.end(),
	                                     [&](const pair<idx_t, idx_t> &write) { return write.second == writer; }),
	                      database_writes.end());
}

void RLSPolicyStore::MarkPolicyChange(const RLSTableTarget &target, idx_t changer) {
	lock_guard<mutex> guard(store_lock);
	auto conflict = [&]() {
		throw TransactionException(
		    "Transaction conflict: cannot change row-level security on table \"%s\": another transaction has "
		    "written to it and has not committed yet, and its rows would land unchecked by the change. Retry once "
		    "it has committed or rolled back.",
		    target.key.table);
	};
	for (auto &write : writes) {
		if (write.second != changer && write.first.SameTable(target)) {
			conflict();
		}
	}
	for (auto &write : database_writes) {
		if (write.second != changer && write.first == target.key.catalog_oid) {
			conflict();
		}
	}
	changing.push_back(target);
	changing_connection = changer;
}

void RLSPolicyStore::ProtectRenamedTo(const RLSTableKey &key) {
	lock_guard<mutex> guard(store_lock);
	renamed_to.push_back(key);
}

void RLSPolicyStore::MarkPolicyLogReachable() {
	policy_log_reachable = true;
}

bool RLSPolicyStore::HasReachablePolicyLog() const {
	return policy_log_reachable;
}

bool RLSPolicyStore::TryGetState(const RLSTableKey &key_p, RLSTableState &result, idx_t table_oid) {
	lock_guard<mutex> guard(store_lock);
	auto key = key_p;
	bool followed = false;
	if (table_oid != DConstants::INVALID_INDEX) {
		// Bounded, so that a chain of renames back and forth cannot loop.
		for (idx_t hop = 0; hop < renamed_away.size(); hop++) {
			bool moved = false;
			for (auto &rename : renamed_away) {
				if (rename.from == key && rename.table_oid == table_oid) {
					key = rename.to;
					moved = true;
					break;
				}
			}
			if (!moved) {
				break;
			}
			followed = true;
		}
	}
	// A transaction that began before a protected table was dropped still finds it in its snapshot,
	// while its policies have been released: refuse it rather than read it unprotected. A table
	// created under the name since is another oid, and is not affected.
	if (table_oid != DConstants::INVALID_INDEX) {
		for (auto &drop : dropped) {
			if (drop.table_oid == table_oid && (drop.key == key || drop.key == key_p)) {
				result = RLSTableState();
				result.enabled = true;
				return true;
			}
		}
	}
	// Ahead of what is filed under the name: a rename onto it is only allowed when nothing is kept
	// there, but an earlier rename away can leave an empty, disabled entry behind.
	for (auto &renamed : renamed_to) {
		if (renamed == key) {
			result = RLSTableState();
			result.enabled = true;
			return true;
		}
	}
	auto entry = tables.find(key);
	if (entry == tables.end()) {
		if (followed) {
			// Renamed away, and nothing filed where it went: refuse rather than read it unprotected.
			result = RLSTableState();
			result.enabled = true;
			return true;
		}
		return false;
	}
	result = entry->second;
	return true;
}

vector<pair<RLSTableKey, RLSTableState>> RLSPolicyStore::List() {
	lock_guard<mutex> guard(store_lock);
	vector<pair<RLSTableKey, RLSTableState>> result;
	for (auto &entry : tables) {
		result.emplace_back(entry.first, entry.second);
	}
	return result;
}

RLSTableKey RLSTableKeyFor(TableCatalogEntry &entry) {
	RLSTableKey key;
	key.catalog_oid = entry.ParentCatalog().GetOid();
	key.schema = entry.ParentSchema().name.GetIdentifierName();
	key.table = entry.name.GetIdentifierName();
	return key;
}

shared_ptr<AttachedDatabase> RLSFindDatabase(ClientContext &context, idx_t catalog_oid) {
	for (auto &attached : DatabaseManager::Get(context).GetDatabases(context)) {
		if (attached->GetCatalog().GetOid() == catalog_oid) {
			return attached;
		}
	}
	return nullptr;
}

string RLSTableKeyName(ClientContext &context, const RLSTableKey &key) {
	auto database = RLSFindDatabase(context, key.catalog_oid);
	auto catalog = database ? database->GetName().GetIdentifierName() : string("(detached)");
	return catalog + "." + key.schema + "." + key.table;
}

static RLSTableKey ResolveFromQualifiedName(ClientContext &context, QualifiedName name) {
	// Route through the catalog so that the search path, the default database and the actual
	// casing are all resolved the same way a plain SELECT would resolve them. This both rejects
	// tables that do not exist and produces a key that the enforcement pass can match exactly.
	auto entry = Catalog::GetEntry<TableCatalogEntry>(context, std::move(name), OnEntryNotFound::THROW_EXCEPTION);
	return RLSTableKeyFor(*entry);
}

RLSTableKey ResolveRLSTableKey(ClientContext &context, const string &qualified_name) {
	return ResolveFromQualifiedName(context, QualifiedName::Parse(qualified_name));
}

RLSTableKey ResolveRLSTableKey(ClientContext &context, const string &schema, const string &table) {
	QualifiedName name(Identifier(INVALID_CATALOG), Identifier(schema), Identifier(table));
	return ResolveFromQualifiedName(context, std::move(name));
}

BoundRLSExpression BindRLSExpression(ClientContext &context, const string &expression, const string &table_alias,
                                     const ColumnList &columns, bool allow_subqueries) {
	// ColumnList still hands back plain strings; the bind context now speaks Identifier.
	vector<Identifier> column_names;
	for (auto &name : columns.GetColumnNames()) {
		column_names.emplace_back(name);
	}
	auto column_types = columns.GetColumnTypes();
	auto parsed = Parser::ParseExpressionList(expression, RLSPolicyParserOptions(context));
	if (parsed.size() != 1) {
		throw BinderException("RLS policy expression must be a single expression, got %llu in '%s'",
		                      (uint64_t)parsed.size(), expression);
	}

	// Bind against a throwaway binder that only sees this one table, so a policy can never
	// reference anything outside the row it is filtering. The binder appends the physical index of
	// every column it resolves to bound_column_ids, which is what we hand back to the caller.
	auto binder = Binder::CreateBinder(context);
	vector<ColumnIndex> bound_column_ids;
	binder->bind_context.AddBaseTable(TableIndex(0), Identifier(table_alias), column_names, column_types,
	                                  bound_column_ids, Identifier(table_alias));
	ExpressionBinder expression_binder(*binder, context);

	auto bound = expression_binder.Bind(parsed[0]);
	if (!bound) {
		throw BinderException("Failed to bind RLS policy expression '%s'", expression);
	}
	auto has_subquery = bound->HasSubquery();
	if (has_subquery && !allow_subqueries) {
		throw NotImplementedException(
		    "RLS expression '%s' contains a subquery, which is not supported here. Subqueries are "
		    "allowed in a policy's USING expression, where they decide row visibility.",
		    expression);
	}
	if (bound->GetReturnType().id() != LogicalTypeId::BOOLEAN) {
		// Throws a clear error when the expression cannot be a predicate at all (e.g. a bare string).
		bound = BoundCastExpression::AddCastToType(context, std::move(bound), LogicalType::BOOLEAN);
	}

	BoundRLSExpression result;
	result.expression = std::move(bound);
	result.has_subquery = has_subquery;
	for (auto &column_id : bound_column_ids) {
		auto logical_index = column_id.GetPrimaryIndex();
		// A generated column is computed above the scan and stored nowhere, so neither half of the
		// enforcement can reach it: the read filter sits on a scan that cannot produce it, and a row
		// being written carries no value for it. Refusing the policy here is what keeps the table
		// queryable - the read path would otherwise ask the scan for a column it does not have.
		if (logical_index < column_names.size() && columns.GetColumn(LogicalIndex(logical_index)).Generated()) {
			throw NotImplementedException(
			    "RLS expression '%s' references '%s', which is a generated column. A policy can only read "
			    "columns the table stores.",
			    expression, column_names[logical_index]);
		}
		result.referenced_columns.push_back(logical_index);
	}
	return result;
}

} // namespace duckdb
