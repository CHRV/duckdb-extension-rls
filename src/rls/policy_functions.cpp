#include "rls/policy_functions.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/attached_database.hpp"
#include "duckdb/main/database_manager.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/planner/expression/bound_constant_expression.hpp"
#include "duckdb/planner/expression/bound_function_expression.hpp"
#include "rls/bypass.hpp"
#include "rls/policy_persistence.hpp"
#include "rls/policy_qualify.hpp"
#include "rls/policy_store.hpp"
#include "rls/policy_transaction.hpp"

#include <algorithm>
#include <tuple>

namespace duckdb {

//===--------------------------------------------------------------------===//
// Shared helpers
//===--------------------------------------------------------------------===//

//! enable_rls / disable_rls / drop_policy accept either a single qualified name or a
//! (schema, table) pair, so that both enable_rls('users') and enable_rls('main', 'users') work.
static RLSTableKey ResolveKeyFromTableArgs(ClientContext &context, const vector<Value> &inputs, idx_t first_arg) {
	for (idx_t i = first_arg; i < inputs.size(); i++) {
		if (inputs[i].IsNull()) {
			throw BinderException("RLS table arguments must not be NULL");
		}
	}
	if (inputs.size() - first_arg == 2) {
		return ResolveRLSTableKey(context, inputs[first_arg].ToString(), inputs[first_arg + 1].ToString());
	}
	return ResolveRLSTableKey(context, inputs[first_arg].ToString());
}

static TableCatalogEntry &GetTableEntry(ClientContext &context, const RLSTableKey &key) {
	auto database = RLSFindDatabase(context, key.catalog_oid);
	if (!database) {
		throw CatalogException("Table '%s' does not exist", RLSTableKeyName(context, key));
	}
	return *Catalog::GetEntry<TableCatalogEntry>(
	    context, QualifiedName(database->GetName(), Identifier(key.schema), Identifier(key.table)),
	    OnEntryNotFound::THROW_EXCEPTION);
}

//! Resolves every name in the policy's expressions the way the creating connection sees them, minus
//! its temporary objects, and stores them qualified, so that no later connection's temp catalog or
//! search_path can change what the policy grants. Then validates both against the table: a policy
//! that cannot be bound must be rejected here - accepting it would leave the table unfiltered at
//! query time.
static void PreparePolicy(ClientContext &context, const RLSTableKey &key, RLSPolicy &policy) {
	auto &table = GetTableEntry(context, key);
	auto &catalog = table.ParentCatalog();
	policy.using_expr =
	    RLSQualifyPolicyExpression(context, policy.using_expr, catalog, key.schema, RLSNameResolution::AT_CREATION);
	if (!policy.check_expr.empty()) {
		policy.check_expr =
		    RLSQualifyPolicyExpression(context, policy.check_expr, catalog, key.schema, RLSNameResolution::AT_CREATION);
	}
	// Validated in the form enforcement binds, which names the database under its current alias.
	auto &columns = table.GetColumns();
	auto bound_form = [&](const string &expression) {
		return RLSQualifyPolicyExpression(context, expression, catalog, key.schema, RLSNameResolution::RECORDED);
	};
	policy.has_subquery =
	    BindRLSExpression(context, bound_form(policy.using_expr), key.table, columns, true).has_subquery;
	if (!policy.check_expr.empty()) {
		policy.check_has_subquery =
		    BindRLSExpression(context, bound_form(policy.check_expr), key.table, columns, true).has_subquery;
	}
}

//! Every management function returns a single boolean row, so they share this state.
struct RLSActionState : public GlobalTableFunctionState {
	bool emitted = false;
};

static unique_ptr<GlobalTableFunctionState> RLSActionInit(ClientContext &, TableFunctionInitInput &) {
	return make_uniq<RLSActionState>();
}

//! Returns false when the single result row has already been emitted.
static bool BeginAction(TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<RLSActionState>();
	if (state.emitted) {
		output.SetCardinality(0);
		return false;
	}
	state.emitted = true;
	return true;
}

static void FinishAction(DataChunk &output) {
	output.SetCardinality(1);
	output.SetValue(0, 0, Value::BOOLEAN(true));
}

static void AddSuccessColumn(vector<LogicalType> &return_types, vector<Identifier> &names) {
	return_types.emplace_back(LogicalType::BOOLEAN);
	names.emplace_back("success");
}

//===--------------------------------------------------------------------===//
// enable_rls / disable_rls
//===--------------------------------------------------------------------===//

struct RLSTableBindData : public TableFunctionData {
	RLSTableKey key;
};

static unique_ptr<FunctionData> RLSTableBind(ClientContext &context, TableFunctionBindInput &input,
                                             vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto result = make_uniq<RLSTableBindData>();
	result->key = ResolveKeyFromTableArgs(context, input.inputs, 0);
	AddSuccessColumn(return_types, names);
	return std::move(result);
}

static void EnableRLSFunc(ClientContext &context, TableFunctionInput &data, DataChunk &output) {
	if (!BeginAction(data, output)) {
		return;
	}
	RLSOperation op;
	op.type = RLSOperationType::ENABLE_TABLE;
	op.key = data.bind_data->Cast<RLSTableBindData>().key;
	RLSTransactionState::Get(context).Push(context, std::move(op));
	FinishAction(output);
}

static void DisableRLSFunc(ClientContext &context, TableFunctionInput &data, DataChunk &output) {
	if (!BeginAction(data, output)) {
		return;
	}
	RLSOperation op;
	op.type = RLSOperationType::DISABLE_TABLE;
	op.key = data.bind_data->Cast<RLSTableBindData>().key;
	RLSTransactionState::Get(context).Push(context, std::move(op));
	FinishAction(output);
}

//===--------------------------------------------------------------------===//
// create_policy
//===--------------------------------------------------------------------===//

struct RLSCreatePolicyBindData : public TableFunctionData {
	RLSTableKey key;
	RLSPolicy policy;
};

static unique_ptr<FunctionData> CreatePolicyBind(ClientContext &context, TableFunctionBindInput &input,
                                                 vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto result = make_uniq<RLSCreatePolicyBindData>();
	if (input.inputs[0].IsNull() || input.inputs[2].IsNull()) {
		throw BinderException("create_policy: policy name and USING expression must not be NULL");
	}
	result->policy.name = input.inputs[0].ToString();
	if (input.inputs[1].IsNull()) {
		throw BinderException("create_policy: table name must not be NULL");
	}
	// The table is always a single (optionally qualified) name here, since inputs[2] is the
	// USING expression rather than a second part of the table reference.
	result->key = ResolveRLSTableKey(context, input.inputs[1].ToString());
	result->policy.using_expr = input.inputs[2].ToString();

	for (auto &named : input.named_parameters) {
		auto key = StringUtil::Lower(named.first.GetIdentifierName());
		if (named.second.IsNull()) {
			throw BinderException("create_policy: named parameter '%s' must not be NULL",
			                      named.first.GetIdentifierName());
		}
		if (key == "permissive") {
			result->policy.permissive = BooleanValue::Get(named.second.DefaultCastAs(LogicalType::BOOLEAN));
		} else if (key == "command") {
			result->policy.command = RLSCommandFromString(named.second.ToString());
		} else if (key == "with_check") {
			result->policy.check_expr = named.second.ToString();
		} else {
			throw BinderException("create_policy: unknown named parameter '%s'", named.first);
		}
	}

	PreparePolicy(context, result->key, result->policy);

	AddSuccessColumn(return_types, names);
	return std::move(result);
}

static void CreatePolicyFunc(ClientContext &context, TableFunctionInput &data, DataChunk &output) {
	if (!BeginAction(data, output)) {
		return;
	}
	auto &bind_data = data.bind_data->Cast<RLSCreatePolicyBindData>();
	RLSOperation op;
	op.type = RLSOperationType::ADD_POLICY;
	op.key = bind_data.key;
	op.policy = bind_data.policy;
	RLSTransactionState::Get(context).Push(context, std::move(op));
	FinishAction(output);
}

//===--------------------------------------------------------------------===//
// drop_policy
//===--------------------------------------------------------------------===//

struct RLSDropPolicyBindData : public TableFunctionData {
	RLSTableKey key;
	string policy_name;
};

static unique_ptr<FunctionData> DropPolicyBind(ClientContext &context, TableFunctionBindInput &input,
                                               vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto result = make_uniq<RLSDropPolicyBindData>();
	if (input.inputs[0].IsNull()) {
		throw BinderException("drop_policy: policy name must not be NULL");
	}
	result->policy_name = input.inputs[0].ToString();
	result->key = ResolveKeyFromTableArgs(context, input.inputs, 1);
	AddSuccessColumn(return_types, names);
	return std::move(result);
}

static void DropPolicyFunc(ClientContext &context, TableFunctionInput &data, DataChunk &output) {
	if (!BeginAction(data, output)) {
		return;
	}
	auto &bind_data = data.bind_data->Cast<RLSDropPolicyBindData>();
	RLSOperation op;
	op.type = RLSOperationType::DROP_POLICY;
	op.key = bind_data.key;
	op.policy_name = bind_data.policy_name;
	RLSTransactionState::Get(context).Push(context, std::move(op));
	FinishAction(output);
}

//===--------------------------------------------------------------------===//
// The statement forms, bound directly by the parser extension
//===--------------------------------------------------------------------===//

//! CREATE POLICY: (name, table, using, with_check, permissive, command)
static unique_ptr<FunctionData> CreatePolicyStatementBind(ClientContext &context, TableFunctionBindInput &input,
                                                          vector<LogicalType> &return_types,
                                                          vector<Identifier> &names) {
	auto result = make_uniq<RLSCreatePolicyBindData>();
	result->policy.name = input.inputs[0].ToString();
	result->key = ResolveRLSTableKey(context, input.inputs[1].ToString());
	result->policy.using_expr = input.inputs[2].ToString();
	if (!input.inputs[3].IsNull()) {
		result->policy.check_expr = input.inputs[3].ToString();
	}
	result->policy.permissive = BooleanValue::Get(input.inputs[4]);
	result->policy.command = RLSCommandFromString(input.inputs[5].ToString());

	PreparePolicy(context, result->key, result->policy);

	AddSuccessColumn(return_types, names);
	return std::move(result);
}

//! ALTER TABLE ... {ENABLE|DISABLE} ROW LEVEL SECURITY: (table, enabled)
struct RLSSetEnabledBindData : public TableFunctionData {
	RLSTableKey key;
	bool enabled = false;
};

static unique_ptr<FunctionData> SetEnabledStatementBind(ClientContext &context, TableFunctionBindInput &input,
                                                        vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto result = make_uniq<RLSSetEnabledBindData>();
	result->key = ResolveRLSTableKey(context, input.inputs[0].ToString());
	result->enabled = BooleanValue::Get(input.inputs[1]);
	AddSuccessColumn(return_types, names);
	return std::move(result);
}

static void SetEnabledStatementFunc(ClientContext &context, TableFunctionInput &data, DataChunk &output) {
	if (!BeginAction(data, output)) {
		return;
	}
	auto &bind_data = data.bind_data->Cast<RLSSetEnabledBindData>();
	RLSOperation op;
	op.type = bind_data.enabled ? RLSOperationType::ENABLE_TABLE : RLSOperationType::DISABLE_TABLE;
	op.key = bind_data.key;
	RLSTransactionState::Get(context).Push(context, std::move(op));
	FinishAction(output);
}

TableFunction GetRLSCreatePolicyStatementFunction() {
	return TableFunction("rls_create_policy_statement",
	                     {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
	                      LogicalType::BOOLEAN, LogicalType::VARCHAR},
	                     CreatePolicyFunc, CreatePolicyStatementBind, RLSActionInit);
}

TableFunction GetRLSSetEnabledStatementFunction() {
	return TableFunction("rls_set_enabled_statement", {LogicalType::VARCHAR, LogicalType::BOOLEAN},
	                     SetEnabledStatementFunc, SetEnabledStatementBind, RLSActionInit);
}

//===--------------------------------------------------------------------===//
// Introspection: rls_tables() and rls_policies()
//===--------------------------------------------------------------------===//

struct RLSListState : public GlobalTableFunctionState {
	vector<vector<Value>> rows;
	idx_t offset = 0;
};

struct RLSListedTable {
	//! The alias the database is attached under now.
	string database_name;
	bool persists;
	RLSTableKey key;
	RLSTableState state;
};

//! Every listed table whose database is still attached, in a stable order so that tests and
//! introspection are deterministic.
static vector<RLSListedTable> ListAttached(ClientContext &context) {
	unordered_map<idx_t, shared_ptr<AttachedDatabase>> databases;
	for (auto &attached : DatabaseManager::Get(context).GetDatabases(context)) {
		databases.emplace(attached->GetCatalog().GetOid(), attached);
	}
	vector<RLSListedTable> result;
	for (auto &entry : RLSTransactionState::Get(context).List(context)) {
		auto database = databases.find(entry.first.catalog_oid);
		if (database == databases.end()) {
			continue;
		}
		auto &attached = *database->second;
		if (!entry.second.enabled && entry.second.policies.empty() &&
		    !Catalog::GetEntry<TableCatalogEntry>(
		        context,
		        QualifiedName(attached.GetName(), Identifier(entry.first.schema), Identifier(entry.first.table)),
		        OnEntryNotFound::RETURN_NULL)) {
			// Nothing is kept under this name any more, and no table has it: what a rename leaves
			// behind, or a table dropped after its policies were.
			continue;
		}
		result.push_back({attached.GetName().GetIdentifierName(), RLSDatabasePersists(attached), std::move(entry.first),
		                  std::move(entry.second)});
	}
	std::sort(result.begin(), result.end(), [](const RLSListedTable &lhs, const RLSListedTable &rhs) {
		return std::tie(lhs.database_name, lhs.key.schema, lhs.key.table) <
		       std::tie(rhs.database_name, rhs.key.schema, rhs.key.table);
	});
	return result;
}

static void EmitRows(RLSListState &state, DataChunk &output) {
	idx_t count = MinValue<idx_t>(STANDARD_VECTOR_SIZE, state.rows.size() - state.offset);
	for (idx_t i = 0; i < count; i++) {
		auto &row = state.rows[state.offset + i];
		for (idx_t col = 0; col < row.size(); col++) {
			output.SetValue(col, i, row[col]);
		}
	}
	state.offset += count;
	output.SetCardinality(count);
}

static unique_ptr<FunctionData> RLSTablesBind(ClientContext &, TableFunctionBindInput &,
                                              vector<LogicalType> &return_types, vector<Identifier> &names) {
	names = {"database_name", "schema_name", "table_name", "rls_enabled", "policy_count", "persisted"};
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
	                LogicalType::BOOLEAN, LogicalType::BIGINT,  LogicalType::BOOLEAN};
	return nullptr;
}

static unique_ptr<GlobalTableFunctionState> RLSTablesInit(ClientContext &context, TableFunctionInitInput &) {
	auto state = make_uniq<RLSListState>();
	for (auto &listed : ListAttached(context)) {
		// `persisted` says whether this table's policies outlive the instance. False for an in-memory
		// database, where they have nothing to outlive, and for one attached read-only, where they are
		// lost on close - which is worth saying out loud rather than discovering at the next open.
		state->rows.push_back({Value(listed.database_name), Value(listed.key.schema), Value(listed.key.table),
		                       Value::BOOLEAN(listed.state.enabled),
		                       Value::BIGINT(NumericCast<int64_t>(listed.state.policies.size())),
		                       Value::BOOLEAN(listed.persists)});
	}
	return std::move(state);
}

static unique_ptr<FunctionData> RLSPoliciesBind(ClientContext &, TableFunctionBindInput &,
                                                vector<LogicalType> &return_types, vector<Identifier> &names) {
	names = {"database_name", "schema_name", "table_name",       "policy_name",
	         "permissive",    "command",     "using_expression", "with_check_expression"};
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
	                LogicalType::BOOLEAN, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR};
	return nullptr;
}

static unique_ptr<GlobalTableFunctionState> RLSPoliciesInit(ClientContext &context, TableFunctionInitInput &) {
	auto state = make_uniq<RLSListState>();
	for (auto &listed : ListAttached(context)) {
		auto &key = listed.key;
		for (auto &policy : listed.state.policies) {
			state->rows.push_back({Value(listed.database_name), Value(key.schema), Value(key.table), Value(policy.name),
			                       Value::BOOLEAN(policy.permissive), Value(RLSCommandToString(policy.command)),
			                       Value(RLSDisplayPolicyExpression(context, policy.using_expr)),
			                       policy.check_expr.empty()
			                           ? Value(LogicalType::VARCHAR)
			                           : Value(RLSDisplayPolicyExpression(context, policy.check_expr))});
		}
	}
	return std::move(state);
}

static void RLSListFunc(ClientContext &, TableFunctionInput &data, DataChunk &output) {
	EmitRows(data.global_state->Cast<RLSListState>(), output);
}

//===--------------------------------------------------------------------===//
// The WITH CHECK guard
//===--------------------------------------------------------------------===//

//! Evaluated as the predicate of a filter placed over the source of an INSERT or UPDATE. It lets
//! every row through, or throws if the row would not be visible under the table's policies. A
//! filter is used rather than an extra projection column so that the operator above keeps seeing
//! exactly the columns it expects.
static void RLSCheckGuardFunc(DataChunk &args, ExpressionState &, Vector &result) {
	UnifiedVectorFormat allowed;
	args.data[0].ToUnifiedFormat(args.size(), allowed);
	auto allowed_data = UnifiedVectorFormat::GetData<bool>(allowed);

	for (idx_t i = 0; i < args.size(); i++) {
		auto idx = allowed.sel->get_index(i);
		// NULL counts as a violation, the same way a NULL policy result hides a row on read.
		if (!allowed.validity.RowIsValid(idx) || !allowed_data[idx]) {
			// The table name is a constant argument, so row 0 always carries it.
			throw PermissionException("new row violates row-level security policy for table \"%s\"",
			                          args.data[1].GetValue(0).ToString());
		}
	}

	result.SetVectorType(VectorType::FLAT_VECTOR);
	auto result_data = FlatVector::GetDataMutable<bool>(result);
	for (idx_t i = 0; i < args.size(); i++) {
		result_data[i] = true;
	}
	FlatVector::ValidityMutable(result).SetAllValid(args.size());
}

static ScalarFunction GetRLSCheckGuardFunction() {
	ScalarFunction guard("rls_check_guard", {LogicalType::BOOLEAN, LogicalType::VARCHAR}, LogicalType::BOOLEAN,
	                     RLSCheckGuardFunc);
	// Must not be folded away or hoisted out of the row loop: it exists for its side effect.
	guard.SetStability(FunctionStability::VOLATILE);
	// A policy that evaluates to NULL is a violation, not a pass, so the guard has to be reached for
	// a NULL argument too. Under the default handling the executor short-circuits NULL inputs to a
	// NULL result without calling the function at all, and the filter would then silently drop the
	// row instead of refusing the statement.
	guard.SetNullHandling(FunctionNullHandling::SPECIAL_HANDLING);
	return guard;
}

unique_ptr<Expression> MakeRLSCheckGuard(unique_ptr<Expression> predicate, const string &table_name) {
	vector<unique_ptr<Expression>> arguments;
	arguments.push_back(std::move(predicate));
	arguments.push_back(make_uniq<BoundConstantExpression>(Value(table_name)));
	// The return type now comes from the bound function itself rather than being passed alongside it.
	return make_uniq<BoundFunctionExpression>(BoundScalarFunction(GetRLSCheckGuardFunction()), std::move(arguments),
	                                          nullptr);
}

//===--------------------------------------------------------------------===//
// The rls_bypass setting
//===--------------------------------------------------------------------===//

//! An embedder that installed its own check answers the bypass question itself, so this setting
//! decides nothing any more and every spelling of it is refused - on, off and RESET alike. Leaving
//! any of them working would say the setting still means something here. A check that wants it to
//! still count reads it, with RLSBypassFromSetting or otherwise.
//!
//! There is nothing left over to clear: installing a check resets the setting, so it reads false
//! from then on rather than whatever it happened to hold.
static void RLSBypassSettingCallback(ClientContext &context, SetScope, Value &) {
	if (!RLSBypassCheckIsDefault(context)) {
		throw PermissionException(
		    "this database answers the bypass question with a check installed by the embedding application, so "
		    "rls_bypass does not apply to it and cannot be changed from SQL");
	}
}

//===--------------------------------------------------------------------===//
// Registration
//===--------------------------------------------------------------------===//

void RegisterRLSFunctions(ExtensionLoader &loader) {
	auto &config = DBConfig::GetConfig(loader.GetDatabaseInstance());
	config.AddExtensionOption(RLS_BYPASS_SETTING,
	                          "Whether this connection reads and writes protected tables unfiltered and "
	                          "unchecked. SET rls_bypass = true applies to one connection, SET GLOBAL "
	                          "rls_bypass = true to the database; false unless asked for",
	                          LogicalType::BOOLEAN, Value::BOOLEAN(false), RLSBypassSettingCallback);

	TableFunctionSet enable_set("enable_rls");
	enable_set.AddFunction(TableFunction({LogicalType::VARCHAR}, EnableRLSFunc, RLSTableBind, RLSActionInit));
	enable_set.AddFunction(
	    TableFunction({LogicalType::VARCHAR, LogicalType::VARCHAR}, EnableRLSFunc, RLSTableBind, RLSActionInit));
	loader.RegisterFunction(enable_set);

	TableFunctionSet disable_set("disable_rls");
	disable_set.AddFunction(TableFunction({LogicalType::VARCHAR}, DisableRLSFunc, RLSTableBind, RLSActionInit));
	disable_set.AddFunction(
	    TableFunction({LogicalType::VARCHAR, LogicalType::VARCHAR}, DisableRLSFunc, RLSTableBind, RLSActionInit));
	loader.RegisterFunction(disable_set);

	TableFunction create_policy({LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR}, CreatePolicyFunc,
	                            CreatePolicyBind, RLSActionInit);
	create_policy.name = "create_policy";
	create_policy.named_parameters["permissive"] = LogicalType::BOOLEAN;
	create_policy.named_parameters["command"] = LogicalType::VARCHAR;
	create_policy.named_parameters["with_check"] = LogicalType::VARCHAR;
	loader.RegisterFunction(create_policy);

	TableFunctionSet drop_set("drop_policy");
	drop_set.AddFunction(
	    TableFunction({LogicalType::VARCHAR, LogicalType::VARCHAR}, DropPolicyFunc, DropPolicyBind, RLSActionInit));
	drop_set.AddFunction(TableFunction({LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR},
	                                   DropPolicyFunc, DropPolicyBind, RLSActionInit));
	loader.RegisterFunction(drop_set);

	TableFunction rls_tables("rls_tables", {}, RLSListFunc, RLSTablesBind, RLSTablesInit);
	loader.RegisterFunction(rls_tables);

	TableFunction rls_policies("rls_policies", {}, RLSListFunc, RLSPoliciesBind, RLSPoliciesInit);
	loader.RegisterFunction(rls_policies);

	// Never called by name: the guard is built as a bound expression directly. It is registered so
	// that a plan carrying one can be serialized and read back, which resolves the function through
	// the catalog.
	loader.RegisterFunction(GetRLSCheckGuardFunction());
}

} // namespace duckdb
