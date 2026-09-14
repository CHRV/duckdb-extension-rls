#include "rls/policy_persistence.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/catalog/catalog_entry/duck_table_entry.hpp"
#include "duckdb/catalog/catalog_entry/schema_catalog_entry.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/data_chunk.hpp"
#include "duckdb/main/attached_database.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/database_manager.hpp"
#include "duckdb/parser/parsed_data/create_schema_info.hpp"
#include "duckdb/parser/parsed_data/create_table_info.hpp"
#include "duckdb/storage/data_table.hpp"
#include "duckdb/storage/table/scan_state.hpp"
#include "duckdb/common/enums/database_modification_type.hpp"
#include "duckdb/transaction/duck_transaction.hpp"
#include "duckdb/transaction/meta_transaction.hpp"

#include <algorithm>

namespace duckdb {

//===--------------------------------------------------------------------===//
// The log's shape
//===--------------------------------------------------------------------===//

//! One row per operation, in the same shape as RLSOperation: replaying the log is replaying the
//! calls that were made. A snapshot of the resulting state would have been smaller, but it would
//! have needed rewriting in place, and a row this extension can only append to is a row no
//! half-finished write can leave inconsistent.
//!
//! has_subquery and check_has_subquery are stored rather than recomputed. They are derived from the
//! expression by the binder, and binding at load time would need the table to still exist with the
//! same columns - which is exactly what a policy outliving its table does not have. Reading them
//! back keeps the load from touching the catalog at all.
enum LogColumn : idx_t {
	LOG_SEQ,
	LOG_OPERATION,
	LOG_SCHEMA,
	LOG_TABLE,
	LOG_POLICY,
	LOG_USING,
	LOG_CHECK,
	LOG_PERMISSIVE,
	LOG_COMMAND,
	LOG_HAS_SUBQUERY,
	LOG_CHECK_HAS_SUBQUERY,
	LOG_COLUMN_COUNT
};

static const char *const LOG_COLUMN_NAMES[LOG_COLUMN_COUNT] = {
    "seq",        "operation", "schema_name", "table_name",   "policy_name",        "using_expression",
    "with_check", "permissive", "command",    "has_subquery", "check_has_subquery"};

static vector<LogicalType> LogColumnTypes() {
	return {LogicalType::BIGINT,  LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
	        LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::BOOLEAN,
	        LogicalType::VARCHAR, LogicalType::BOOLEAN, LogicalType::BOOLEAN};
}

static string OperationToString(RLSOperationType type) {
	switch (type) {
	case RLSOperationType::ENABLE_TABLE:
		return "ENABLE";
	case RLSOperationType::DISABLE_TABLE:
		return "DISABLE";
	case RLSOperationType::ADD_POLICY:
		return "ADD_POLICY";
	case RLSOperationType::DROP_POLICY:
		return "DROP_POLICY";
	default:
		throw InternalException("Unknown RLS operation");
	}
}

//! Returns false for a row this build does not understand. A log written by a later version is read
//! as far as it can be rather than refused: the rows it does understand still protect their tables,
//! and refusing the lot would leave every table in the database unprotected instead.
static bool OperationFromString(const string &name, RLSOperationType &result) {
	if (name == "ENABLE") {
		result = RLSOperationType::ENABLE_TABLE;
	} else if (name == "DISABLE") {
		result = RLSOperationType::DISABLE_TABLE;
	} else if (name == "ADD_POLICY") {
		result = RLSOperationType::ADD_POLICY;
	} else if (name == "DROP_POLICY") {
		result = RLSOperationType::DROP_POLICY;
	} else {
		return false;
	}
	return true;
}

bool RLSIsPolicyLog(const RLSTableKey &key) {
	return StringUtil::CIEquals(key.schema, RLS_LOG_SCHEMA) && StringUtil::CIEquals(key.table, RLS_LOG_TABLE);
}

//===--------------------------------------------------------------------===//
// Finding the database a key names
//===--------------------------------------------------------------------===//

//! The catalog that can hold a log, or nothing. A log is only useful where it will still be there
//! next time: an in-memory database closes with the process, and a read-only one cannot be written
//! to at all. Neither is an error - enforcement for the life of the instance is what was asked for
//! and is what happens - so the caller carries on without a log.
static optional_ptr<Catalog> LoggableCatalog(ClientContext &context, const string &catalog_name) {
	auto catalog = Catalog::GetCatalogEntry(context, Identifier(catalog_name));
	if (!catalog) {
		return nullptr;
	}
	if (catalog->GetCatalogType() != "duckdb" || catalog->InMemory()) {
		return nullptr;
	}
	auto &attached = catalog->GetAttached();
	if (attached.IsReadOnly() || attached.IsTemporary() || attached.IsSystem()) {
		return nullptr;
	}
	return catalog;
}

static optional_ptr<TableCatalogEntry> FindLogTable(ClientContext &context, Catalog &catalog) {
	QualifiedName name(catalog.GetName(), Identifier(RLS_LOG_SCHEMA), Identifier(RLS_LOG_TABLE));
	return Catalog::GetEntry<TableCatalogEntry>(context, std::move(name), OnEntryNotFound::RETURN_NULL);
}

//! Creates schema and table on first use, inside the caller's transaction, so a rolled back
//! create_policy leaves no trace of either.
static TableCatalogEntry &GetOrCreateLogTable(ClientContext &context, Catalog &catalog) {
	auto existing = FindLogTable(context, catalog);
	if (existing) {
		return *existing;
	}

	CreateSchemaInfo schema_info;
	// A schema carries its own name in the Schema() slot, so the path is [catalog, schema] with an
	// empty trailing name - the shape the WAL replays and the binder builds.
	vector<Identifier> schema_path {catalog.GetName(), Identifier(RLS_LOG_SCHEMA)};
	schema_info.SetQualifiedName(QualifiedName(std::move(schema_path), Identifier()));
	schema_info.on_conflict = OnCreateConflict::IGNORE_ON_CONFLICT;
	catalog.CreateSchema(context, schema_info);

	auto table_info = make_uniq<CreateTableInfo>(
	    QualifiedName(catalog.GetName(), Identifier(RLS_LOG_SCHEMA), Identifier(RLS_LOG_TABLE)));
	auto types = LogColumnTypes();
	for (idx_t i = 0; i < LOG_COLUMN_COUNT; i++) {
		table_info->columns.AddColumn(ColumnDefinition(LOG_COLUMN_NAMES[i], types[i]));
	}
	table_info->on_conflict = OnCreateConflict::IGNORE_ON_CONFLICT;
	catalog.CreateTable(context, std::move(table_info));

	auto created = FindLogTable(context, catalog);
	if (!created) {
		throw InternalException("Failed to create the RLS policy log in database '%s'",
		                        catalog.GetName().GetIdentifierName());
	}
	return *created;
}

//===--------------------------------------------------------------------===//
// Reading the log
//===--------------------------------------------------------------------===//

static Value OptionalString(const string &value) {
	return value.empty() ? Value(LogicalType::VARCHAR) : Value(value);
}

static string StringOrEmpty(const Value &value) {
	return value.IsNull() ? string() : value.ToString();
}

static bool BoolOrFalse(const Value &value) {
	return value.IsNull() ? false : BooleanValue::Get(value);
}

//! Reads the whole log through the storage layer rather than by running a query: this is called
//! from QueryBegin, where the statement that is about to run has not been planned yet and no
//! second one can be started, and it keeps the read outside the enforcement the log itself is under.
static vector<pair<int64_t, RLSOperation>> ReadLog(ClientContext &context, Catalog &catalog,
                                                   TableCatalogEntry &table_entry) {
	vector<pair<int64_t, RLSOperation>> result;
	auto &duck_table = table_entry.Cast<DuckTableEntry>();
	auto &storage = duck_table.GetStorage();
	auto &transaction = DuckTransaction::Get(context, catalog);

	// A log written by a later version may carry columns this build has never heard of, and reading
	// the ones it knows by position is what lets it replay such a log instead of refusing it. Fewer
	// columns than this build expects is the other way round: there is no earlier format, so it is
	// not a log at all and is refused rather than read past the end of.
	auto expected_types = LogColumnTypes();
	if (duck_table.GetColumns().LogicalColumnCount() < LOG_COLUMN_COUNT) {
		throw InvalidInputException(
		    "the row-level security policy log in database '%s' has %llu columns where this build expects at least "
		    "%llu; this build cannot read it",
		    catalog.GetName().GetIdentifierName(), (uint64_t)duck_table.GetColumns().LogicalColumnCount(),
		    (uint64_t)LOG_COLUMN_COUNT);
	}
	vector<StorageIndex> column_ids;
	vector<LogicalType> types;
	for (idx_t i = 0; i < LOG_COLUMN_COUNT; i++) {
		if (duck_table.GetColumn(LogicalIndex(i)).GetType() != expected_types[i]) {
			throw InvalidInputException(
			    "the row-level security policy log in database '%s' has a column '%s' of an unexpected type; "
			    "this build cannot read it",
			    catalog.GetName().GetIdentifierName(), LOG_COLUMN_NAMES[i]);
		}
		column_ids.emplace_back(i);
		types.push_back(expected_types[i]);
	}

	TableScanState scan_state;
	storage.InitializeScan(context, transaction, scan_state, column_ids);

	DataChunk chunk;
	chunk.Initialize(Allocator::Get(context), types);
	while (true) {
		chunk.Reset();
		storage.Scan(transaction, chunk, scan_state);
		if (chunk.size() == 0) {
			break;
		}
		for (idx_t row = 0; row < chunk.size(); row++) {
			RLSOperationType type;
			if (!OperationFromString(chunk.GetValue(LOG_OPERATION, row).ToString(), type)) {
				continue;
			}
			RLSOperation op;
			op.type = type;
			// The catalog name is not in the log: it is the name this database happens to be
			// attached under, which is a property of the session rather than of the file. A
			// database attached under another alias carries the same policies.
			op.key.catalog = catalog.GetName().GetIdentifierName();
			op.key.schema = chunk.GetValue(LOG_SCHEMA, row).ToString();
			op.key.table = chunk.GetValue(LOG_TABLE, row).ToString();
			op.policy_name = StringOrEmpty(chunk.GetValue(LOG_POLICY, row));
			op.policy.name = op.policy_name;
			op.policy.using_expr = StringOrEmpty(chunk.GetValue(LOG_USING, row));
			op.policy.check_expr = StringOrEmpty(chunk.GetValue(LOG_CHECK, row));
			op.policy.permissive = BoolOrFalse(chunk.GetValue(LOG_PERMISSIVE, row));
			op.policy.command = RLSCommandFromString(chunk.GetValue(LOG_COMMAND, row).ToString());
			op.policy.has_subquery = BoolOrFalse(chunk.GetValue(LOG_HAS_SUBQUERY, row));
			op.policy.check_has_subquery = BoolOrFalse(chunk.GetValue(LOG_CHECK_HAS_SUBQUERY, row));
			result.emplace_back(chunk.GetValue(LOG_SEQ, row).GetValue<int64_t>(), std::move(op));
		}
	}

	// Replay order decides the outcome - a DROP replayed before its ADD would leave a dropped policy
	// in force - so it is carried in the log rather than inherited from the order a scan happens to
	// return rows in. Stable, so that two operations stamped in the same transaction keep theirs.
	std::stable_sort(result.begin(), result.end(),
	                 [](const pair<int64_t, RLSOperation> &lhs, const pair<int64_t, RLSOperation> &rhs) {
		                 return lhs.first < rhs.first;
	                 });
	return result;
}

//===--------------------------------------------------------------------===//
// Loading
//===--------------------------------------------------------------------===//

//! Replays one database's log into the store, once per instance. Applied straight to the committed
//! state rather than through the transaction: these operations were committed before this database
//! was opened, and a rollback of the statement that happened to trigger the load must not undo them.
static void LoadCatalog(ClientContext &context, Catalog &catalog) {
	auto &store = RLSPolicyStore::Get(context);
	if (store.CatalogLoaded(catalog.GetOid())) {
		return;
	}
	auto table_entry = FindLogTable(context, catalog);
	if (!table_entry) {
		// No log: either nothing was ever declared on this database, or the log was dropped. Both
		// read the same from here, and both leave the database's tables unprotected.
		store.MarkCatalogLoaded(catalog.GetOid(), 0);
		return;
	}
	// A log exists on disk, so from here on this instance has something to enforce even if every
	// table it protects is later disabled: see the comment on policy_log_reachable for why that is
	// never taken back.
	store.MarkPolicyLogReachable();

	auto entries = ReadLog(context, catalog, *table_entry);
	vector<RLSOperation> operations;
	int64_t next_seq = 0;
	for (auto &entry : entries) {
		next_seq = MaxValue<int64_t>(next_seq, entry.first + 1);
		operations.push_back(std::move(entry.second));
	}
	// Replaying a log twice lands on the same state - an ADD replaces by name, a DROP of what is not
	// there does nothing - so two connections racing on their first query cost a second replay and
	// nothing else.
	store.Apply(operations);
	store.MarkCatalogLoaded(catalog.GetOid(), next_seq);
}

void RLSLoadPersistedPolicies(ClientContext &context, RLSCatalogMemo &memo) {
	auto &store = RLSPolicyStore::Get(context);
	for (auto &attached : DatabaseManager::Get(context).GetDatabases(context)) {
		if (attached->IsSystem() || attached->IsTemporary()) {
			continue;
		}
		auto &catalog = attached->GetCatalog();
		auto oid = catalog.GetOid();
		auto name = catalog.GetName().GetIdentifierName();
		auto seen = memo.resolved.find(oid);
		if (seen != memo.resolved.end() && seen->second == name) {
			continue;
		}
		// Every attached database, not only the ones that can hold a log: an in-memory database
		// attached under an alias a file database used to answer to would otherwise inherit that
		// file's policies, which is the same bug by another route.
		store.SyncCatalogIdentity(name, oid);
		if (catalog.GetCatalogType() == "duckdb" && !catalog.InMemory()) {
			LoadCatalog(context, catalog);
		}
		// Memoised after LoadCatalog, not before: a database whose log throws - a damaged log is
		// refused, not ignored - has to be retried on the next query rather than being marked resolved
		// and silently skipped forever.
		memo.resolved[oid] = name;
	}
}

//===--------------------------------------------------------------------===//
// Writing
//===--------------------------------------------------------------------===//

bool RLSDatabasePersists(ClientContext &context, const string &catalog) {
	return LoggableCatalog(context, catalog) != nullptr;
}

static void AppendOperations(ClientContext &context, Catalog &catalog, const vector<const RLSOperation *> &operations) {
	// The log has to be read before it is written, or a fresh connection would stamp sequence
	// numbers that collide with the ones already in the file. LoadCatalog is a no-op after the first
	// call, which is the usual case: QueryBegin has already run it for every attached database.
	LoadCatalog(context, catalog);

	// The statement being run is a CALL, which the binder had no reason to register as writing
	// anything, so the transaction on this database is still marked read-only and would refuse both
	// the catalog entry and the append. Declaring the modification here is what makes a policy change
	// a write - and brings with it DuckDB's rule that one transaction writes to one database, so a
	// transaction that has already written to another cannot declare a policy here.
	auto modification = DatabaseModificationType::INSERT_DATA | DatabaseModificationType::CREATE_CATALOG_ENTRY;
	MetaTransaction::Get(context).ModifyDatabase(catalog.GetAttached(), modification);

	auto &table_entry = GetOrCreateLogTable(context, catalog);
	// The log now exists in this database, whether it was already there or just created here, so
	// this instance has something to enforce from this point on regardless of what happens to any
	// table's policies later - see the comment on policy_log_reachable.
	RLSPolicyStore::Get(context).MarkPolicyLogReachable();
	auto &duck_table = table_entry.Cast<DuckTableEntry>();
	auto seq = RLSPolicyStore::Get(context).ReserveLogSequence(catalog.GetOid(), operations.size());

	DataChunk chunk;
	auto types = LogColumnTypes();
	chunk.Initialize(Allocator::Get(context), types);
	for (idx_t i = 0; i < operations.size(); i++) {
		auto &op = *operations[i];
		chunk.SetValue(LOG_SEQ, i, Value::BIGINT(seq + NumericCast<int64_t>(i)));
		chunk.SetValue(LOG_OPERATION, i, Value(OperationToString(op.type)));
		chunk.SetValue(LOG_SCHEMA, i, Value(op.key.schema));
		chunk.SetValue(LOG_TABLE, i, Value(op.key.table));
		chunk.SetValue(LOG_POLICY, i,
		               OptionalString(op.type == RLSOperationType::DROP_POLICY ? op.policy_name : op.policy.name));
		chunk.SetValue(LOG_USING, i, OptionalString(op.policy.using_expr));
		chunk.SetValue(LOG_CHECK, i, OptionalString(op.policy.check_expr));
		chunk.SetValue(LOG_PERMISSIVE, i, Value::BOOLEAN(op.policy.permissive));
		chunk.SetValue(LOG_COMMAND, i, Value(RLSCommandToString(op.policy.command)));
		chunk.SetValue(LOG_HAS_SUBQUERY, i, Value::BOOLEAN(op.policy.has_subquery));
		chunk.SetValue(LOG_CHECK_HAS_SUBQUERY, i, Value::BOOLEAN(op.policy.check_has_subquery));
	}
	chunk.SetCardinality(operations.size());

	// Straight into the transaction's local storage: the append becomes visible when the surrounding
	// transaction commits and disappears when it rolls back, which is the same rule the in-memory
	// copy follows. The table carries no constraints, so there are none to bind.
	vector<unique_ptr<BoundConstraint>> no_constraints;
	duck_table.GetStorage().LocalAppend(duck_table, context, chunk, no_constraints);
}

void RLSPersistOperations(ClientContext &context, const vector<RLSOperation> &operations) {
	// Grouped by database so that a transaction touching two of them writes one batch to each, and
	// so that a database with no log yet only grows one when something is actually declared on it.
	vector<string> catalog_order;
	unordered_map<string, vector<const RLSOperation *>> by_catalog;
	for (auto &op : operations) {
		auto entry = by_catalog.find(op.key.catalog);
		if (entry == by_catalog.end()) {
			catalog_order.push_back(op.key.catalog);
			by_catalog[op.key.catalog] = {&op};
		} else {
			entry->second.push_back(&op);
		}
	}

	for (auto &catalog_name : catalog_order) {
		auto catalog = LoggableCatalog(context, catalog_name);
		if (!catalog) {
			continue;
		}
		AppendOperations(context, *catalog, by_catalog[catalog_name]);
	}
}

} // namespace duckdb
