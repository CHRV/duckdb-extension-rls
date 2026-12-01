#include "rls/policy_drop.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/catalog/catalog_search_path.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/attached_database.hpp"
#include "duckdb/main/client_data.hpp"
#include "duckdb/main/database_manager.hpp"
#include "duckdb/main/settings.hpp"
#include "duckdb/parser/parsed_data/drop_info.hpp"
#include "duckdb/planner/binder.hpp"
#include "duckdb/planner/operator/logical_get.hpp"
#include "duckdb/planner/planner_extension.hpp"
#include "rls/policy_store.hpp"
#include "rls/policy_transaction.hpp"

namespace duckdb {

namespace {

struct ReleasedTable {
	RLSTableKey key;
	RLSTableState state;
	idx_t table_oid;
};

//! The tables with row-level security state that the drop takes with it, found before it runs: once
//! it has, their oids are no longer there to be read.
vector<ReleasedTable> TablesGoing(ClientContext &context, RLSTransactionState &state, const DropInfo &info) {
	vector<ReleasedTable> result;
	auto &name = info.GetQualifiedName();
	// [catalog, schema, table] for a table, [catalog, schemas..., schema] for a schema. A shorter one
	// is an IF EXISTS that found nothing.
	auto is_schema = info.type == CatalogType::SCHEMA_ENTRY;
	if (name.Path().size() < (is_schema ? 2 : 3)) {
		return result;
	}
	auto catalog = Catalog::GetCatalogEntry(context, name.Path().front());
	if (!catalog) {
		return result;
	}
	for (auto &listed : state.List(context)) {
		auto &key = listed.first;
		if (key.catalog_oid != catalog->GetOid() || (!listed.second.enabled && listed.second.policies.empty())) {
			continue;
		}
		auto goes = is_schema ? Identifier(key.schema) == name.Name()
		                      : Identifier(key.schema) == name.Schema() && Identifier(key.table) == name.Name();
		if (!goes) {
			continue;
		}
		auto table = Catalog::GetEntry<TableCatalogEntry>(
		    context, QualifiedName(catalog->GetName(), Identifier(key.schema), Identifier(key.table)),
		    OnEntryNotFound::RETURN_NULL);
		if (!table) {
			// State under a name with no table - left by a table dropped by an earlier build, or by a
			// DuckDB without the extension - is not this drop's to release.
			continue;
		}
		result.push_back({key, listed.second, table->oid});
	}
	return result;
}

//! What PhysicalDrop does for a table or a schema.
void PerformDrop(ClientContext &context, DropInfo &info) {
	if (info.type != CatalogType::SCHEMA_ENTRY) {
		Catalog::GetCatalog(context, info.GetQualifiedName().Catalog()).DropEntry(context, info);
		return;
	}
	auto &name = info.GetQualifiedName();
	auto &catalog = Catalog::GetCatalog(context, name.Path().front());
	catalog.DropEntry(context, info);
	// A dropped current schema is reset to the default, as PhysicalDrop does.
	auto &default_entry = ClientData::Get(context).catalog_search_path->GetDefault();
	auto &current_catalog = default_entry.GetCatalog();
	auto resolved_current_catalog =
	    IsInvalidCatalog(current_catalog) ? DatabaseManager::GetDefaultDatabase(context) : current_catalog;
	if (catalog.GetName() == resolved_current_catalog && default_entry.GetSchema() == name.Name()) {
		SchemaSetting::SetLocal(context, DEFAULT_SCHEMA);
	}
}

void ExecuteDrop(ClientContext &context, DropInfo &info) {
	auto &state = RLSTransactionState::Get(context);
	auto going = TablesGoing(context, state, info);
	PerformDrop(context, info);
	for (auto &table : going) {
		for (auto &policy : table.state.policies) {
			RLSOperation drop;
			drop.type = RLSOperationType::DROP_POLICY;
			drop.key = table.key;
			drop.policy_name = policy.name;
			state.Push(context, std::move(drop), false);
		}
		if (table.state.enabled) {
			RLSOperation disable;
			disable.type = RLSOperationType::DISABLE_TABLE;
			disable.key = table.key;
			state.Push(context, std::move(disable), false);
		}
		state.RecordDrop(RLSDroppedTable {table.key, table.table_oid});
	}
}

struct RLSDropData : public TableFunctionData {
	explicit RLSDropData(unique_ptr<DropInfo> info_p) : info(std::move(info_p)) {
	}
	unique_ptr<DropInfo> info;

	unique_ptr<FunctionData> Copy() const override {
		return make_uniq<RLSDropData>(info->Copy());
	}
	bool Equals(const FunctionData &other) const override {
		return this == &other;
	}
};

struct RLSDropState : public GlobalTableFunctionState {
	bool done = false;
};

unique_ptr<GlobalTableFunctionState> RLSDropInit(ClientContext &, TableFunctionInitInput &) {
	return make_uniq<RLSDropState>();
}

void RLSDropFunction(ClientContext &context, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<RLSDropState>();
	output.SetCardinality(0);
	if (state.done) {
		return;
	}
	state.done = true;
	ExecuteDrop(context, *data.bind_data->Cast<RLSDropData>().info);
}

} // namespace

bool RLSIsPolicyReleasingDrop(const DropInfo &info) {
	return info.type == CatalogType::TABLE_ENTRY || info.type == CatalogType::SCHEMA_ENTRY;
}

unique_ptr<LogicalOperator> RLSPlanPolicyReleasingDrop(PlannerExtensionInput &input, unique_ptr<DropInfo> info) {
	TableFunction function("rls_drop", {}, RLSDropFunction, nullptr, RLSDropInit);
	auto get =
	    make_uniq<LogicalGet>(input.binder.GenerateTableIndex(), function, make_uniq<RLSDropData>(std::move(info)),
	                          vector<LogicalType> {LogicalType::BOOLEAN}, vector<Identifier> {Identifier("Success")});
	get->AddColumnId(0);
	get->ResolveOperatorTypes();
	return std::move(get);
}

} // namespace duckdb
