#include "rls/policy_functions.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/planner/expression/bound_constant_expression.hpp"
#include "duckdb/planner/expression/bound_function_expression.hpp"
#include "rls/principal.hpp"
#include "rls/policy_store.hpp"
#include "rls/policy_transaction.hpp"

namespace duckdb {

const char *const RLS_USER_SETTING = "rls_user";
const char *const RLS_SEALED_SETTING = "rls_sealed";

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

static const ColumnList &GetTableColumns(ClientContext &context, const RLSTableKey &key) {
	auto entry = Catalog::GetEntry<TableCatalogEntry>(
	    context, QualifiedName(Identifier(key.catalog), Identifier(key.schema), Identifier(key.table)),
	    OnEntryNotFound::THROW_EXCEPTION);
	return entry->GetColumns();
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

	// Validate both expressions against the real table schema now. A policy that cannot be bound
	// must be rejected here - accepting it would leave the table unfiltered at query time.
	auto &columns = GetTableColumns(context, result->key);
	auto bound_using = BindRLSExpression(context, result->policy.using_expr, result->key.table, columns, true);
	result->policy.has_subquery = bound_using.has_subquery;
	if (!result->policy.check_expr.empty()) {
		auto bound_check = BindRLSExpression(context, result->policy.check_expr, result->key.table, columns, true);
		result->policy.check_has_subquery = bound_check.has_subquery;
	}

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
                                                          vector<LogicalType> &return_types, vector<Identifier> &names) {
	auto result = make_uniq<RLSCreatePolicyBindData>();
	result->policy.name = input.inputs[0].ToString();
	result->key = ResolveRLSTableKey(context, input.inputs[1].ToString());
	result->policy.using_expr = input.inputs[2].ToString();
	if (!input.inputs[3].IsNull()) {
		result->policy.check_expr = input.inputs[3].ToString();
	}
	result->policy.permissive = BooleanValue::Get(input.inputs[4]);
	result->policy.command = RLSCommandFromString(input.inputs[5].ToString());

	auto &columns = GetTableColumns(context, result->key);
	auto bound_using = BindRLSExpression(context, result->policy.using_expr, result->key.table, columns, true);
	result->policy.has_subquery = bound_using.has_subquery;
	if (!result->policy.check_expr.empty()) {
		auto bound_check = BindRLSExpression(context, result->policy.check_expr, result->key.table, columns, true);
		result->policy.check_has_subquery = bound_check.has_subquery;
	}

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
	names = {"database_name", "schema_name", "table_name", "rls_enabled", "policy_count"};
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::BOOLEAN,
	                LogicalType::BIGINT};
	return nullptr;
}

static unique_ptr<GlobalTableFunctionState> RLSTablesInit(ClientContext &context, TableFunctionInitInput &) {
	// Gated on the same capability as changing a policy: a policy expression names columns and
	// spells out the tenancy rule, so a connection that may not write one has no business
	// reading it either. PostgreSQL leaves pg_policies world-readable; sealed mode does not.
	RLSRequireAdministrator(context, "inspect row-level security policies");
	auto state = make_uniq<RLSListState>();
	for (auto &entry : RLSTransactionState::Get(context).List(context)) {
		state->rows.push_back({Value(entry.first.catalog), Value(entry.first.schema), Value(entry.first.table),
		                       Value::BOOLEAN(entry.second.enabled),
		                       Value::BIGINT(NumericCast<int64_t>(entry.second.policies.size()))});
	}
	return std::move(state);
}

static unique_ptr<FunctionData> RLSPoliciesBind(ClientContext &, TableFunctionBindInput &,
                                                vector<LogicalType> &return_types, vector<Identifier> &names) {
	names = {"database_name", "schema_name",  "table_name", "policy_name",
	         "permissive",    "command", "using_expression", "with_check_expression"};
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
	                LogicalType::BOOLEAN, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR};
	return nullptr;
}

static unique_ptr<GlobalTableFunctionState> RLSPoliciesInit(ClientContext &context, TableFunctionInitInput &) {
	// Gated on the same capability as changing a policy: a policy expression names columns and
	// spells out the tenancy rule, so a connection that may not write one has no business
	// reading it either. PostgreSQL leaves pg_policies world-readable; sealed mode does not.
	RLSRequireAdministrator(context, "inspect row-level security policies");
	auto state = make_uniq<RLSListState>();
	for (auto &entry : RLSTransactionState::Get(context).List(context)) {
		for (auto &policy : entry.second.policies) {
			state->rows.push_back({Value(entry.first.catalog), Value(entry.first.schema), Value(entry.first.table),
			                       Value(policy.name), Value::BOOLEAN(policy.permissive),
			                       Value(RLSCommandToString(policy.command)), Value(policy.using_expr),
			                       policy.check_expr.empty() ? Value(LogicalType::VARCHAR) : Value(policy.check_expr)});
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
// rls_current_user()
//===--------------------------------------------------------------------===//

static void RLSCurrentUserFunc(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	string user;
	result.SetVectorType(VectorType::CONSTANT_VECTOR);
	if (!RLSTryGetCurrentIdentity(context, user)) {
		// No identity configured: leave it NULL so that `col = rls_current_user()` filters
		// everything out instead of matching rows.
		ConstantVector::SetNull(result, true);
		return;
	}
	result.SetValue(0, Value(user));
}

//! A bound principal outranks the setting, and a sealed database ignores it outright, so in both
//! cases SET rls_user would change nothing. Refusing it is what keeps that legible: a session that
//! believes it switched identity and did not is worse off than one that cannot switch at all.
static void RLSUserSettingCallback(ClientContext &context, SetScope, Value &) {
	if (RLSHasBoundPrincipal(context)) {
		throw PermissionException("this connection runs as a principal bound by the embedding application, so "
		                          "rls_user does not apply to it and cannot be changed from SQL");
	}
	if (RLSIsSealed(context)) {
		throw PermissionException("row-level security is sealed, so identities come only from a principal bound by "
		                          "the embedding application and rls_user is never consulted");
	}
}

//! Closing the latch is allowed from SQL because it only ever moves towards enforcement, and
//! because it is the one part of the seam a host that cannot call into C++ - a Python or Node
//! embedder - can still reach. Opening it is not allowed from anywhere.
static void RLSSealedSettingCallback(ClientContext &context, SetScope, Value &parameter) {
	auto requested = !parameter.IsNull() && BooleanValue::Get(parameter);
	if (requested) {
		RLSSeal(DatabaseInstance::GetDatabase(context));
		return;
	}
	if (RLSIsSealed(context)) {
		throw PermissionException("row-level security has been sealed; that cannot be undone for the lifetime of "
		                          "this database");
	}
}

//===--------------------------------------------------------------------===//
// Registration
//===--------------------------------------------------------------------===//

void RegisterRLSFunctions(ExtensionLoader &loader) {
	auto &config = DBConfig::GetConfig(loader.GetDatabaseInstance());
	config.AddExtensionOption(RLS_USER_SETTING,
	                          "Identity of the current user, returned by rls_current_user() and usable in RLS "
	                          "policy expressions. Only consulted on a connection that has no identity bound "
	                          "through RLSBindIdentity",
	                          LogicalType::VARCHAR, Value(), RLSUserSettingCallback);

	config.AddExtensionOption(RLS_SEALED_SETTING,
	                          "Whether row-level security is sealed: once true, only a principal bound through "
	                          "RLSBindPrincipal has an identity, may administer policies, or may bypass them. "
	                          "One-way - it cannot be set back to false",
	                          LogicalType::BOOLEAN, Value::BOOLEAN(false), RLSSealedSettingCallback);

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


	ScalarFunction current_user("rls_current_user", {}, LogicalType::VARCHAR, RLSCurrentUserFunc);
	// VOLATILE on purpose. A CONSISTENT function gets folded into a constant while the policy is
	// bound, and the optimizer does not re-run for a cached prepared statement - so the plan would
	// keep serving the identity that was active at PREPARE time to whoever executes it later.
	// Staying volatile keeps the call in the plan and reads the setting at execution time.
	current_user.SetStability(FunctionStability::VOLATILE);
	loader.RegisterFunction(current_user);
}

} // namespace duckdb
