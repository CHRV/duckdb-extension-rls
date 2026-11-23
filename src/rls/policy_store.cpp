#include "rls/policy_store.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/catalog/catalog_entry/schema_catalog_entry.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/qualified_name.hpp"
#include "duckdb/planner/binder.hpp"
#include "duckdb/planner/expression/bound_cast_expression.hpp"
#include "duckdb/planner/expression_binder.hpp"

#include <algorithm>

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

bool RLSPolicyStore::CurrentKey(const RLSOperation &operation, RLSTableKey &key) const {
	// Resolved here, under the same lock SyncCatalogIdentity re-keys under, rather than against the
	// catalog: if the store has not seen a rename yet, the old alias is the one its entries are still
	// under, and the next sync carries this operation along with them. A database the store does not
	// track - a temporary one - keeps the alias it was named by.
	key = operation.key;
	if (operation.catalog_oid == DConstants::INVALID_INDEX) {
		return true;
	}
	if (replaced_oids.count(operation.catalog_oid) > 0) {
		return false;
	}
	auto name = catalog_name_by_oid.find(operation.catalog_oid);
	if (name != catalog_name_by_oid.end()) {
		key.catalog = name->second;
	}
	return true;
}

void RLSPolicyStore::UpdateCatalogNames(vector<RLSOperation> &operations) {
	lock_guard<mutex> guard(store_lock);
	vector<RLSOperation> current;
	for (auto &operation : operations) {
		RLSTableKey key;
		if (CurrentKey(operation, key)) {
			operation.key = std::move(key);
			current.push_back(std::move(operation));
		}
	}
	operations = std::move(current);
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

void RLSPolicyStore::Apply(const vector<RLSOperation> &operations) {
	lock_guard<mutex> guard(store_lock);
	// Applied to copies first, and swapped in only once every operation in the batch has landed. The
	// caller has already emptied its pending list by the time this runs, so there is nothing to retry
	// with: an operation that threw halfway through would leave the store holding half a transaction
	// for good. ApplyRLSOperation throws for an operation type it does not recognise, which nothing
	// produces today and which a fifth enumerator would.
	unordered_map<RLSTableKey, RLSTableState, RLSTableKeyHash> updated;
	for (auto &operation : operations) {
		RLSTableKey key;
		if (!CurrentKey(operation, key)) {
			continue;
		}
		auto entry = updated.find(key);
		if (entry == updated.end()) {
			RLSTableState state;
			auto existing = tables.find(key);
			if (existing != tables.end()) {
				state = existing->second;
			}
			entry = updated.emplace(std::move(key), std::move(state)).first;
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

void RLSPolicyStore::MarkCatalogLoaded(idx_t oid, int64_t next_sequence) {
	lock_guard<mutex> guard(store_lock);
	// Two connections racing on their first query both replay, and both land here. Keeping the
	// higher sequence number is what stops the loser from handing out numbers already in the log.
	// A fresh entry starts at 0, which next_sequence never goes below.
	auto &next = loaded_catalogs[oid];
	next = MaxValue<int64_t>(next, next_sequence);
	unreadable_logs.erase(oid);
	unreadable_count = unreadable_logs.size();
}

void RLSPolicyStore::MarkLogUnreadable(idx_t oid, string reason) {
	lock_guard<mutex> guard(store_lock);
	unreadable_logs[oid] = std::move(reason);
	unreadable_count = unreadable_logs.size();
}

bool RLSPolicyStore::HasUnreadableLog() const {
	return unreadable_count > 0;
}

bool RLSPolicyStore::IsLogUnreadable(idx_t oid) {
	if (unreadable_count == 0) {
		return false;
	}
	lock_guard<mutex> guard(store_lock);
	return unreadable_logs.find(oid) != unreadable_logs.end();
}

bool RLSPolicyStore::TryGetUnreadableLog(const string &catalog, string &reason) {
	if (unreadable_count == 0) {
		return false;
	}
	lock_guard<mutex> guard(store_lock);
	auto oid = oid_by_catalog_name.find(catalog);
	if (oid == oid_by_catalog_name.end()) {
		return false;
	}
	auto entry = unreadable_logs.find(oid->second);
	if (entry == unreadable_logs.end()) {
		return false;
	}
	reason = entry->second;
	return true;
}

int64_t RLSPolicyStore::ReserveLogSequence(idx_t oid, idx_t count) {
	lock_guard<mutex> guard(store_lock);
	auto &next = loaded_catalogs[oid];
	auto first = next;
	next += NumericCast<int64_t>(count);
	return first;
}

vector<pair<RLSTableKey, RLSTableState>> RLSPolicyStore::ExtractCatalog(const string &catalog) {
	// Collected rather than handed out while iterating, so that a caller re-inserting what it gets
	// back cannot trigger a rehash under a live iterator.
	vector<pair<RLSTableKey, RLSTableState>> extracted;
	for (auto it = tables.begin(); it != tables.end();) {
		if (it->first.catalog == catalog) {
			extracted.emplace_back(it->first, std::move(it->second));
			it = tables.erase(it);
		} else {
			++it;
		}
	}
	return extracted;
}

void RLSPolicyStore::SyncCatalogIdentity(const string &name, idx_t oid) {
	lock_guard<mutex> guard(store_lock);

	auto by_name = oid_by_catalog_name.find(name);
	if (by_name != oid_by_catalog_name.end() && by_name->second == oid) {
		// The common case: this alias still names the database it named last time this was asked.
		return;
	}

	bool changed = false;
	if (by_name != oid_by_catalog_name.end()) {
		// The alias now names a different database - it was detached and something else attached in
		// its place. Everything recorded under it belongs to the database that is gone, and nothing
		// will ever ask for it again under the old oid, since DatabaseManager::NextOid only increments.
		auto stale_oid = by_name->second;
		ExtractCatalog(name);
		catalog_name_by_oid.erase(stale_oid);
		loaded_catalogs.erase(stale_oid);
		unreadable_logs.erase(stale_oid);
		unreadable_count = unreadable_logs.size();
		replaced_oids.insert(stale_oid);
		changed = true;
	}

	auto by_oid = catalog_name_by_oid.find(oid);
	if (by_oid != catalog_name_by_oid.end() && by_oid->second != name) {
		// The same database has been renamed with ALTER DATABASE ... SET ALIAS TO. It is the same file
		// with the same policies, so its entries are re-keyed to the new alias rather than dropped, and
		// loaded_catalogs is left alone - the log has already been replayed and the oid has not changed.
		auto old_name = by_oid->second;
		for (auto &entry : ExtractCatalog(old_name)) {
			entry.first.catalog = name;
			tables[std::move(entry.first)] = std::move(entry.second);
		}
		oid_by_catalog_name.erase(old_name);
		changed = true;
	}

	if (changed) {
		RecomputeEnabledTables();
	}

	oid_by_catalog_name[name] = oid;
	catalog_name_by_oid[oid] = name;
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
	policy_change_in_progress = false;
}

void RLSPolicyStore::MarkPolicyLogReachable() {
	policy_log_reachable = true;
}

bool RLSPolicyStore::HasReachablePolicyLog() const {
	return policy_log_reachable;
}

bool RLSPolicyStore::TryGetState(const RLSTableKey &key, RLSTableState &result) {
	lock_guard<mutex> guard(store_lock);
	auto entry = tables.find(key);
	if (entry == tables.end()) {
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
	// Stable output so that tests and introspection are deterministic.
	std::sort(result.begin(), result.end(),
	          [](const pair<RLSTableKey, RLSTableState> &lhs, const pair<RLSTableKey, RLSTableState> &rhs) {
		          return lhs.first.ToString() < rhs.first.ToString();
	          });
	return result;
}

RLSTableKey RLSTableKeyFor(const TableCatalogEntry &entry) {
	RLSTableKey key;
	key.catalog = entry.ParentCatalog().GetName().GetIdentifierName();
	key.schema = entry.ParentSchema().name.GetIdentifierName();
	key.table = entry.name.GetIdentifierName();
	return key;
}

static RLSTableKey ResolveFromQualifiedName(ClientContext &context, QualifiedName name) {
	// Route through the catalog so that the search path, the default database and the actual
	// casing are all resolved the same way a plain SELECT would resolve them. This both rejects
	// tables that do not exist and produces a key that the optimizer can match exactly.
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
	auto parsed = Parser::ParseExpressionList(expression, context.GetParserOptions());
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
