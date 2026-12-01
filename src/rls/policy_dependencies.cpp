#include "rls/policy_dependencies.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/catalog/catalog_entry/schema_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/attached_database.hpp"
#include "duckdb/parser/parsed_data/alter_info.hpp"
#include "duckdb/parser/parsed_data/alter_table_info.hpp"
#include "duckdb/parser/parsed_data/drop_info.hpp"
#include "duckdb/planner/operator/logical_alter.hpp"
#include "duckdb/planner/operator/logical_create.hpp"
#include "duckdb/planner/operator/logical_create_table.hpp"
#include "duckdb/planner/operator/logical_drop.hpp"
#include "rls/policy_qualify.hpp"
#include "rls/policy_store.hpp"
#include "rls/policy_transaction.hpp"

namespace duckdb {

namespace {

//! The catalog sets DuckDB keeps entries in: a name is unique within one, not across them.
enum class EntryKind : uint8_t { RELATION, FUNCTION, TABLE_FUNCTION, TYPE, OTHER };

EntryKind KindOf(CatalogType type) {
	switch (type) {
	case CatalogType::TABLE_ENTRY:
	case CatalogType::VIEW_ENTRY:
		return EntryKind::RELATION;
	case CatalogType::SCALAR_FUNCTION_ENTRY:
	case CatalogType::AGGREGATE_FUNCTION_ENTRY:
	case CatalogType::MACRO_ENTRY:
	case CatalogType::WINDOW_FUNCTION_ENTRY:
		return EntryKind::FUNCTION;
	case CatalogType::TABLE_FUNCTION_ENTRY:
	case CatalogType::TABLE_MACRO_ENTRY:
		return EntryKind::TABLE_FUNCTION;
	case CatalogType::TYPE_ENTRY:
		return EntryKind::TYPE;
	default:
		return EntryKind::OTHER;
	}
}

struct ObjectIdentity {
	idx_t catalog_oid = DConstants::INVALID_INDEX;
	Identifier schema;
	Identifier name;
	EntryKind kind = EntryKind::OTHER;

	bool operator==(const ObjectIdentity &other) const {
		return catalog_oid == other.catalog_oid && kind == other.kind && schema == other.schema && name == other.name;
	}
	bool IsTable(const RLSTableKey &key) const {
		return kind == EntryKind::RELATION && catalog_oid == key.catalog_oid && schema == key.schema &&
		       name == key.table;
	}
};

ObjectIdentity IdentityOf(CatalogEntry &entry) {
	ObjectIdentity result;
	result.catalog_oid = entry.ParentCatalog().GetOid();
	result.schema = entry.ParentSchema().name;
	result.name = entry.name;
	result.kind = KindOf(entry.type);
	return result;
}

//! A bound DDL statement names its target as catalog.schema.name; one whose target was not found
//! (IF EXISTS) has no catalog, and is not anything a policy reads.
bool IdentityOf(ClientContext &context, const QualifiedName &name, CatalogType type, ObjectIdentity &result) {
	if (name.Path().size() < 3) {
		return false;
	}
	auto catalog = Catalog::GetCatalogEntry(context, name.Catalog());
	if (!catalog) {
		return false;
	}
	result.catalog_oid = catalog->GetOid();
	result.schema = name.Schema();
	result.name = name.Name();
	result.kind = KindOf(type);
	return true;
}

struct PolicyRef {
	RLSTableKey table;
	string policy;
};

//! The policy reads, calls or casts to this object.
struct ObjectUse {
	ObjectIdentity object;
	PolicyRef by;
};

//! The policy reads this column of its own table.
struct ColumnUse {
	Identifier column;
	PolicyRef by;
};

//! The policy uses this column name without saying which table it belongs to.
struct BareColumn {
	Identifier column;
	PolicyRef by;
};

struct PolicyDependencies {
	vector<ObjectUse> objects;
	vector<ColumnUse> columns;
	vector<BareColumn> bare_columns;
	//! Tables row-level security is enabled on, or that hold policies, whichever is the case.
	vector<pair<RLSTableKey, bool>> tables;

	optional_ptr<const ObjectUse> FindObject(const ObjectIdentity &object, bool exclude_own_table) const {
		for (auto &use : objects) {
			if (use.object == object && !(exclude_own_table && object.IsTable(use.by.table))) {
				return &use;
			}
		}
		return nullptr;
	}
	optional_ptr<const ColumnUse> FindColumn(const RLSTableKey &table, const Identifier &column) const {
		for (auto &use : columns) {
			if (use.by.table == table && use.column == column) {
				return &use;
			}
		}
		return nullptr;
	}
	bool UsesBare(const PolicyRef &by, const Identifier &column) const {
		for (auto &bare : bare_columns) {
			if (bare.by.table == by.table && bare.by.policy == by.policy && bare.column == column) {
				return true;
			}
		}
		return false;
	}
	optional_ptr<const pair<RLSTableKey, bool>> FindTable(const ObjectIdentity &object) const {
		for (auto &table : tables) {
			if (object.IsTable(table.first)) {
				return &table;
			}
		}
		return nullptr;
	}
};

void CollectExpression(ClientContext &context, Catalog &catalog, TableCatalogEntry &table, const RLSTableKey &key,
                       const RLSPolicy &policy, const string &expression, PolicyDependencies &result) {
	if (expression.empty()) {
		return;
	}
	RLSPolicyNames names;
	BoundRLSExpression bound;
	try {
		auto qualified =
		    RLSQualifyPolicyExpression(context, expression, catalog, key.schema, RLSNameResolution::RECORDED, names);
		bound = BindRLSExpression(context, qualified, key.table, table.GetColumns(), true);
	} catch (Exception &) {
		// A policy that no longer binds already refuses every query on its table; there is nothing
		// left for a DDL statement to break.
		return;
	}
	PolicyRef by {key, policy.name};
	for (auto &entry : names.entries) {
		result.objects.push_back({IdentityOf(entry.get()), by});
	}
	auto &columns = table.GetColumns();
	for (auto index : bound.referenced_columns) {
		if (index < columns.LogicalColumnCount()) {
			result.columns.push_back({columns.GetColumn(LogicalIndex(index)).GetName(), by});
		}
	}
	for (auto &column : names.bare_columns) {
		result.bare_columns.push_back({column, by});
	}
}

PolicyDependencies CollectDependencies(ClientContext &context, RLSTransactionState &state) {
	PolicyDependencies result;
	for (auto &listed : state.List(context)) {
		auto &key = listed.first;
		auto &table_state = listed.second;
		if (!table_state.enabled && table_state.policies.empty()) {
			continue;
		}
		result.tables.emplace_back(key, table_state.enabled);
		auto database = RLSFindDatabase(context, key.catalog_oid);
		if (!database) {
			continue;
		}
		auto &catalog = database->GetCatalog();
		auto table = Catalog::GetEntry<TableCatalogEntry>(
		    context, QualifiedName(catalog.GetName(), Identifier(key.schema), Identifier(key.table)),
		    OnEntryNotFound::RETURN_NULL);
		if (!table) {
			continue;
		}
		for (auto &policy : table_state.policies) {
			CollectExpression(context, catalog, *table, key, policy, policy.using_expr, result);
			CollectExpression(context, catalog, *table, key, policy, policy.check_expr, result);
		}
	}
	return result;
}

[[noreturn]] void RefuseFor(ClientContext &context, const string &action, const PolicyRef &by) {
	throw DependencyException(StringUtil::Format(
	    "Cannot %s because policy \"%s\" on table %s depends on it. Drop the policy with drop_policy() first, "
	    "and create it again afterwards if it still applies.",
	    action, by.policy, RLSTableKeyName(context, by.table)));
}

string Describe(const ObjectIdentity &object) {
	return "\"" + object.schema.GetIdentifierName() + "." + object.name.GetIdentifierName() + "\"";
}

//! Whether the object the statement changes is one a policy reads; refuses it if so. A table a
//! policy reads from its own table is the policy's own business: dropping that table drops nothing
//! another table relies on.
void RefuseIfUsed(ClientContext &context, const PolicyDependencies &dependencies, const ObjectIdentity &object,
                  const string &action) {
	auto use = dependencies.FindObject(object, true);
	if (use) {
		RefuseFor(context, action, use->by);
	}
}

void CheckDrop(ClientContext &context, RLSTransactionState &state, LogicalDrop &drop) {
	auto &info = *drop.info;
	auto &name = info.GetQualifiedName();
	if (info.type == CatalogType::SCHEMA_ENTRY) {
		// [catalog, schemas..., schema]
		if (name.Path().size() < 2) {
			return;
		}
		auto catalog = Catalog::GetCatalogEntry(context, name.Path().front());
		if (!catalog) {
			return;
		}
		auto dependencies = CollectDependencies(context, state);
		for (auto &use : dependencies.objects) {
			auto in_schema = use.object.catalog_oid == catalog->GetOid() && use.object.schema == name.Name();
			auto table_goes_too = use.by.table.catalog_oid == catalog->GetOid() && use.by.table.schema == name.Name();
			if (in_schema && !table_goes_too) {
				RefuseFor(context, "drop schema \"" + name.Name().GetIdentifierName() + "\"", use.by);
			}
		}
		return;
	}
	ObjectIdentity object;
	if (!IdentityOf(context, name, info.type, object) || object.kind == EntryKind::OTHER) {
		return;
	}
	RefuseIfUsed(context, CollectDependencies(context, state), object, "drop " + Describe(object));
}

//! A table created where row-level security keeps state. Replacing a protected table would put
//! another table under its policies without a drop to release them, and a CREATE TABLE ... AS SELECT
//! there would come out protected by policies left by a table that had the name before - an earlier
//! build's drop, or one by a DuckDB without the extension - holding rows no WITH CHECK saw.
void CheckCreateTableOverState(ClientContext &context, RLSTransactionState &state, LogicalCreateTable &create) {
	auto &info = create.info->Base();
	RLSTableKey key;
	key.catalog_oid = create.schema.ParentCatalog().GetOid();
	key.schema = create.schema.name.GetIdentifierName();
	key.table = info.GetQualifiedName().Name().GetIdentifierName();
	bool has_state = false;
	for (auto &listed : state.List(context)) {
		// By name, the way the catalog compares them, and not by the spelling the key was filed under.
		if (listed.first.catalog_oid == key.catalog_oid && Identifier(listed.first.schema) == create.schema.name &&
		    Identifier(listed.first.table) == info.GetQualifiedName().Name() &&
		    (listed.second.enabled || !listed.second.policies.empty())) {
			has_state = true;
			key = listed.first;
		}
	}
	if (!has_state) {
		return;
	}
	auto existing = Catalog::GetEntry<TableCatalogEntry>(
	    context, QualifiedName(create.schema.ParentCatalog().GetName(), create.schema.name, Identifier(key.table)),
	    OnEntryNotFound::RETURN_NULL);
	if (existing && info.on_conflict == OnCreateConflict::REPLACE_ON_CONFLICT) {
		throw DependencyException(StringUtil::Format(
		    "Cannot replace table %s: row-level security is enabled on it or it has policies. Drop it with DROP "
		    "TABLE first, which drops its policies, and create it again.",
		    RLSTableKeyName(context, key)));
	}
	if (!existing && !create.children.empty()) {
		throw DependencyException(StringUtil::Format(
		    "Cannot create table %s from a query: row-level security still keeps state under that name, from a "
		    "table that had it before, and the rows would not go through its WITH CHECK. Create the table first "
		    "and insert the rows, or create it and drop it to release that state.",
		    RLSTableKeyName(context, key)));
	}
}

void CheckCreateOrReplace(ClientContext &context, RLSTransactionState &state, LogicalOperator &plan) {
	optional_ptr<CreateInfo> info;
	optional_ptr<SchemaCatalogEntry> schema;
	if (plan.type == LogicalOperatorType::LOGICAL_CREATE_TABLE) {
		auto &create = plan.Cast<LogicalCreateTable>();
		CheckCreateTableOverState(context, state, create);
		info = &create.info->Base();
		schema = &create.schema;
	} else {
		auto &create = plan.Cast<LogicalCreate>();
		info = create.info.get();
		schema = create.schema;
	}
	if (!info || !schema || info->on_conflict != OnCreateConflict::REPLACE_ON_CONFLICT) {
		return;
	}
	ObjectIdentity object;
	object.catalog_oid = schema->ParentCatalog().GetOid();
	object.schema = schema->name;
	object.name = info->GetQualifiedName().Name();
	object.kind = KindOf(info->type);
	if (object.kind == EntryKind::OTHER) {
		return;
	}
	RefuseIfUsed(context, CollectDependencies(context, state), object, "replace " + Describe(object));
}

// Every kind of ALTER is listed with no default, so that a DuckDB upgrade adding one fails to build
// until it is classified.
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic error "-Wswitch"
#endif
void CheckAlterTable(ClientContext &context, RLSTransactionState &state, AlterTableInfo &info,
                     const ObjectIdentity &object) {
	auto dependencies = CollectDependencies(context, state);
	auto protected_table = dependencies.FindTable(object);
	auto read_by_policy = dependencies.FindObject(object, false);
	auto table_name = Describe(object);

	// A column a policy of this table reads, or any column of it once a policy reads the whole table.
	auto refuse_column_change = [&](const Identifier &column, const string &action) {
		if (protected_table) {
			auto use = dependencies.FindColumn(protected_table->first, column);
			if (use) {
				RefuseFor(context, action, use->by);
			}
		}
		if (read_by_policy) {
			RefuseFor(context, action, read_by_policy->by);
		}
	};

	switch (info.alter_table_type) {
	case AlterTableType::RENAME_TABLE:
		// Followed: rls/policy_rename.hpp carries the policies across when the rename runs.
		return;
	case AlterTableType::RENAME_COLUMN: {
		// Followed for the table's own policies, where rls/policy_rename.hpp can tell what each
		// reference means. A policy of another table reading this one names it inside a subquery,
		// where a bare name may be either table's.
		auto use = dependencies.FindObject(object, true);
		if (use) {
			auto &column = info.Cast<RenameColumnInfo>().old_name;
			RefuseFor(context, "rename column \"" + column.GetIdentifierName() + "\" of " + table_name, use->by);
		}
		return;
	}
	case AlterTableType::REMOVE_COLUMN: {
		auto &column = info.Cast<RemoveColumnInfo>().removed_column;
		refuse_column_change(column, "drop column \"" + column.GetIdentifierName() + "\" of " + table_name);
		return;
	}
	case AlterTableType::ALTER_COLUMN_TYPE: {
		auto &column = info.Cast<ChangeColumnTypeInfo>().column_name;
		refuse_column_change(column,
		                     "change the type of column \"" + column.GetIdentifierName() + "\" of " + table_name);
		if (protected_table && protected_table->second && !state.MayBypass()) {
			// Changing a type rewrites every row, the ones the policies hide included: a failed
			// conversion reports the value, and USING writes whatever it computes into all of them.
			throw PermissionException(
			    "Cannot change the type of a column of %s: row-level security is enabled on it, and changing a "
			    "column's type reads and rewrites every row, including the rows this connection may not see.",
			    table_name);
		}
		return;
	}
	case AlterTableType::ADD_FIELD:
	case AlterTableType::REMOVE_FIELD:
	case AlterTableType::RENAME_FIELD: {
		auto column = info.GetColumnName();
		refuse_column_change(column,
		                     "change the fields of column \"" + column.GetIdentifierName() + "\" of " + table_name);
		return;
	}
	case AlterTableType::ADD_COLUMN: {
		// A column added to a table a policy's subquery reads takes over any unqualified reference of
		// that name the policy meant for an outer table: `m.member = owner` would become
		// `m.member = m.owner`.
		auto column = info.Cast<AddColumnInfo>().new_column.GetName();
		auto &column_name = column.GetIdentifierName();
		for (auto &use : dependencies.objects) {
			if (use.object == object && dependencies.UsesBare(use.by, column)) {
				RefuseFor(context,
				          "add a column named \"" + column_name + "\" to " + table_name +
				              ", which would take over the name \"" + column_name + "\" in the policy,",
				          use.by);
			}
		}
		return;
	}
	case AlterTableType::INVALID:
	case AlterTableType::SET_DEFAULT:
	case AlterTableType::FOREIGN_KEY_CONSTRAINT:
	case AlterTableType::SET_NOT_NULL:
	case AlterTableType::DROP_NOT_NULL:
	case AlterTableType::SET_COLUMN_COMMENT:
	case AlterTableType::ADD_CONSTRAINT:
	case AlterTableType::SET_PARTITIONED_BY:
	case AlterTableType::SET_SORTED_BY:
	case AlterTableType::SET_TABLE_OPTIONS:
	case AlterTableType::RESET_TABLE_OPTIONS:
		return;
	}
}

void CheckAlter(ClientContext &context, RLSTransactionState &state, LogicalAlter &alter) {
	auto &info = *alter.info;
	ObjectIdentity object;
	if (!IdentityOf(context, info.GetQualifiedName(), info.GetCatalogType(), object)) {
		return;
	}
	switch (info.type) {
	case AlterType::ALTER_TABLE:
		CheckAlterTable(context, state, info.Cast<AlterTableInfo>(), object);
		return;
	case AlterType::ALTER_VIEW:
		// The only ALTER VIEW is a rename, which rls/policy_rename.hpp follows.
		return;
	case AlterType::ALTER_SCALAR_FUNCTION:
	case AlterType::ALTER_TABLE_FUNCTION:
		// A function given another overload no longer is what the policy called.
		RefuseIfUsed(context, CollectDependencies(context, state), object, "alter " + Describe(object));
		return;
	case AlterType::INVALID:
	case AlterType::ALTER_SEQUENCE:
	case AlterType::CHANGE_OWNERSHIP:
	case AlterType::SET_COMMENT:
	case AlterType::SET_COLUMN_COMMENT:
	case AlterType::ALTER_DATABASE:
		return;
	}
}
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

} // namespace

void RLSRefuseBreakingPolicyDependencies(ClientContext &context, RLSTransactionState &state, LogicalOperator &plan) {
	switch (plan.type) {
	case LogicalOperatorType::LOGICAL_DROP:
		CheckDrop(context, state, plan.Cast<LogicalDrop>());
		break;
	case LogicalOperatorType::LOGICAL_ALTER:
		CheckAlter(context, state, plan.Cast<LogicalAlter>());
		break;
	case LogicalOperatorType::LOGICAL_CREATE_TABLE:
	case LogicalOperatorType::LOGICAL_CREATE_VIEW:
	case LogicalOperatorType::LOGICAL_CREATE_MACRO:
	case LogicalOperatorType::LOGICAL_CREATE_TYPE:
		CheckCreateOrReplace(context, state, plan);
		break;
	default:
		break;
	}
}

} // namespace duckdb
