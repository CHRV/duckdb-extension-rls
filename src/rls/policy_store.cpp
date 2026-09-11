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

void RLSPolicyStore::Apply(const vector<RLSOperation> &operations) {
	lock_guard<mutex> guard(store_lock);
	for (auto &operation : operations) {
		ApplyRLSOperation(tables[operation.key], operation);
	}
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
	key.catalog = entry.ParentCatalog().GetName();
	key.schema = entry.ParentSchema().name;
	key.table = entry.name;
	return key;
}

static RLSTableKey ResolveFromQualifiedName(ClientContext &context, QualifiedName name) {
	// Route through the catalog so that the search path, the default database and the actual
	// casing are all resolved the same way a plain SELECT would resolve them. This both rejects
	// tables that do not exist and produces a key that the optimizer can match exactly.
	auto &entry = Catalog::GetEntry<TableCatalogEntry>(context, name.catalog, name.schema, name.name);
	return RLSTableKeyFor(entry);
}

RLSTableKey ResolveRLSTableKey(ClientContext &context, const string &qualified_name) {
	return ResolveFromQualifiedName(context, QualifiedName::Parse(qualified_name));
}

RLSTableKey ResolveRLSTableKey(ClientContext &context, const string &schema, const string &table) {
	QualifiedName name;
	name.catalog = INVALID_CATALOG;
	name.schema = schema;
	name.name = table;
	return ResolveFromQualifiedName(context, std::move(name));
}

BoundRLSExpression BindRLSExpression(ClientContext &context, const string &expression, const string &table_alias,
                                     const vector<string> &column_names, const vector<LogicalType> &column_types) {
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
	binder->bind_context.AddBaseTable(0, table_alias, column_names, column_types, bound_column_ids, table_alias);
	ExpressionBinder expression_binder(*binder, context);

	auto bound = expression_binder.Bind(parsed[0]);
	if (!bound) {
		throw BinderException("Failed to bind RLS policy expression '%s'", expression);
	}
	if (bound->HasSubquery()) {
		// Subqueries are flattened into joins by the binder, which has already finished by the
		// time the optimizer injects this expression - nothing downstream would ever flatten it,
		// and the query would fail on every scan of the table. Reject it here instead, while the
		// policy is being declared.
		throw NotImplementedException(
		    "RLS policy expression '%s' contains a subquery, which is not supported. A policy is "
		    "restricted to expressions over the columns of its own table, plus functions such as "
		    "rls_current_user() and getvariable().",
		    expression);
	}
	if (bound->return_type.id() != LogicalTypeId::BOOLEAN) {
		// Throws a clear error when the expression cannot be a predicate at all (e.g. a bare string).
		bound = BoundCastExpression::AddCastToType(context, std::move(bound), LogicalType::BOOLEAN);
	}

	BoundRLSExpression result;
	result.expression = std::move(bound);
	for (auto &column_id : bound_column_ids) {
		result.referenced_columns.push_back(column_id.GetPrimaryIndex());
	}
	return result;
}

} // namespace duckdb
