#include "rls/policy_rename.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/catalog/catalog_entry/schema_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/attached_database.hpp"
#include "duckdb/parser/expression/list.hpp"
#include "duckdb/parser/parsed_data/alter_info.hpp"
#include "duckdb/parser/parsed_data/alter_table_info.hpp"
#include "duckdb/parser/parsed_expression_iterator.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/query_node/list.hpp"
#include "duckdb/parser/statement/select_statement.hpp"
#include "duckdb/parser/tableref/list.hpp"
#include "duckdb/planner/binder.hpp"
#include "duckdb/planner/operator/logical_get.hpp"
#include "duckdb/planner/planner_extension.hpp"
#include "rls/policy_qualify.hpp"
#include "rls/policy_store.hpp"
#include "rls/policy_transaction.hpp"

namespace duckdb {

namespace {

enum class RenameKind : uint8_t { TABLE, VIEW, COLUMN };

struct RenameRequest {
	RenameKind kind;
	//! The renamed table or view, or the table whose column is renamed.
	idx_t catalog_oid = DConstants::INVALID_INDEX;
	Identifier schema;
	Identifier name;
	//! The new name of the table or view, or of the column.
	Identifier new_name;
	//! The column being renamed.
	Identifier column;

	bool IsRelation(idx_t oid, const Identifier &schema_p, const Identifier &name_p) const {
		return oid == catalog_oid && schema_p == schema && name_p == name;
	}
	RLSTableKey Key() const {
		RLSTableKey key;
		key.catalog_oid = catalog_oid;
		key.schema = schema.GetIdentifierName();
		key.table = name.GetIdentifierName();
		return key;
	}
	RLSTableKey NewKey() const {
		auto key = Key();
		key.table = new_name.GetIdentifierName();
		return key;
	}
};

bool TryReadRequest(ClientContext &context, const AlterInfo &info, RenameRequest &request) {
	auto &name = info.GetQualifiedName();
	if (name.Path().size() != 3) {
		return false;
	}
	if (info.type == AlterType::ALTER_TABLE) {
		auto &table_info = info.Cast<AlterTableInfo>();
		if (table_info.alter_table_type == AlterTableType::RENAME_TABLE) {
			request.kind = RenameKind::TABLE;
			request.new_name = table_info.Cast<RenameTableInfo>().new_table_name;
		} else if (table_info.alter_table_type == AlterTableType::RENAME_COLUMN) {
			auto &column_info = table_info.Cast<RenameColumnInfo>();
			request.kind = RenameKind::COLUMN;
			request.column = column_info.old_name;
			request.new_name = column_info.new_name;
		} else {
			return false;
		}
	} else if (info.type == AlterType::ALTER_VIEW) {
		auto &view_info = info.Cast<AlterViewInfo>();
		if (view_info.alter_view_type != AlterViewType::RENAME_VIEW) {
			return false;
		}
		request.kind = RenameKind::VIEW;
		request.new_name = view_info.Cast<RenameViewInfo>().new_view_name;
	} else {
		return false;
	}
	auto catalog = Catalog::GetCatalogEntry(context, name.Catalog());
	if (!catalog) {
		return false;
	}
	request.catalog_oid = catalog->GetOid();
	request.schema = name.Schema();
	request.name = name.Name();
	return true;
}

//! Rewrites a stored policy expression for a rename. Three things can need following:
//!
//! - a renamed table or view the expression reads keeps the name it was read by, as an alias, so
//!   that every column reference qualified with it still binds: `FROM main.e` becomes
//!   `FROM main.e2 AS e`;
//! - the protected table's own name, which its policies use to qualify its columns, wherever no
//!   FROM item in between defines that name for itself;
//! - a column of the protected table, renamed only where nothing but the protected table can be
//!   meant, outside every subquery. Inside one, a bare name may belong to the subquery's own table,
//!   so a column name showing up there is reported instead of guessed at.
class PolicyRenamer {
public:
	PolicyRenamer(ClientContext &context, idx_t own_catalog_oid, const RenameRequest &request,
	              const Identifier &own_alias)
	    : context(context), own_catalog_oid(own_catalog_oid), request(request), own_alias(own_alias) {
	}

	bool column_in_subquery = false;

	void VisitExpression(ParsedExpression &expr, idx_t depth, bool alias_shadowed) {
		switch (expr.GetExpressionClass()) {
		case ExpressionClass::COLUMN_REF:
			VisitColumnRef(expr.Cast<ColumnRefExpression>(), depth, alias_shadowed);
			break;
		case ExpressionClass::SUBQUERY:
			VisitNode(*expr.Cast<SubqueryExpression>().SubqueryMutable()->node, depth + 1, alias_shadowed);
			break;
		default:
			break;
		}
		// A subquery's operand, the left side of IN or ANY, is evaluated where the subquery sits.
		ParsedExpressionIterator::EnumerateChildren(
		    expr, [&](ParsedExpression &child) { VisitExpression(child, depth, alias_shadowed); });
	}

private:
	ClientContext &context;
	idx_t own_catalog_oid;
	const RenameRequest &request;
	//! The name the protected table's columns are qualified with in its policies.
	Identifier own_alias;

	bool RenamesOwnTable() const {
		return request.kind == RenameKind::TABLE && own_alias == request.name;
	}

	void VisitColumnRef(ColumnRefExpression &ref, idx_t depth, bool alias_shadowed) {
		auto &names = ref.ColumnNamesMutable();
		if (RenamesOwnTable() && !alias_shadowed && names.size() >= 2 && names[0] == own_alias) {
			names[0] = request.new_name;
		}
		if (request.kind != RenameKind::COLUMN || own_alias != request.name) {
			return;
		}
		if (depth > 0) {
			for (auto &part : names) {
				if (part == request.column) {
					column_in_subquery = true;
				}
			}
			return;
		}
		if (names.size() >= 2 && names[0] == own_alias) {
			if (names[1] == request.column) {
				names[1] = request.new_name;
			}
		} else if (names[0] == request.column) {
			// The column itself, or the column a struct field is read from.
			names[0] = request.new_name;
		}
	}

	static void CollectAliases(TableRef &ref, vector<Identifier> &aliases) {
		if (ref.type == TableReferenceType::JOIN) {
			auto &join = ref.Cast<JoinRef>();
			CollectAliases(*join.left, aliases);
			CollectAliases(*join.right, aliases);
			return;
		}
		if (!ref.alias.empty()) {
			aliases.push_back(ref.alias);
		} else if (ref.type == TableReferenceType::BASE_TABLE) {
			aliases.push_back(ref.Cast<BaseTableRef>().Table());
		}
	}

	void VisitNode(QueryNode &node, idx_t depth, bool alias_shadowed) {
		for (auto &cte : node.cte_map.map) {
			if (cte.second->query_node) {
				VisitNode(*cte.second->query_node, depth, alias_shadowed);
			}
		}
		switch (node.type) {
		case QueryNodeType::SELECT_NODE: {
			auto &select = node.Cast<SelectNode>();
			auto shadowed = alias_shadowed;
			if (select.from_table) {
				vector<Identifier> aliases;
				CollectAliases(*select.from_table, aliases);
				for (auto &alias : aliases) {
					shadowed = shadowed || alias == own_alias;
				}
			}
			ParsedExpressionIterator::EnumerateQueryNodeModifiers(
			    node, [&](unique_ptr<ParsedExpression> &child) { VisitExpression(*child, depth, shadowed); });
			for (auto &item : select.select_list) {
				VisitExpression(*item, depth, shadowed);
			}
			for (auto &group : select.groups.group_expressions) {
				VisitExpression(*group, depth, shadowed);
			}
			for (auto slot : {&select.where_clause, &select.having, &select.qualify}) {
				if (*slot) {
					VisitExpression(**slot, depth, shadowed);
				}
			}
			if (select.from_table) {
				VisitRef(*select.from_table, depth, shadowed);
			}
			break;
		}
		case QueryNodeType::SET_OPERATION_NODE:
			for (auto &child : node.Cast<SetOperationNode>().children) {
				VisitNode(*child, depth, alias_shadowed);
			}
			break;
		case QueryNodeType::RECURSIVE_CTE_NODE: {
			auto &recursive = node.Cast<RecursiveCTENode>();
			VisitNode(*recursive.left, depth, alias_shadowed);
			VisitNode(*recursive.right, depth, alias_shadowed);
			break;
		}
		default:
			break;
		}
	}

	bool NamesRenamedRelation(const QualifiedName &name) {
		auto &path = name.Path();
		if (path.size() == 2) {
			return request.IsRelation(own_catalog_oid, path[0], path[1]);
		}
		if (path.size() == 3) {
			auto catalog = Catalog::GetCatalogEntry(context, path[0]);
			return catalog && request.IsRelation(catalog->GetOid(), path[1], path[2]);
		}
		return false;
	}

	void VisitRef(TableRef &ref, idx_t depth, bool alias_shadowed) {
		switch (ref.type) {
		case TableReferenceType::BASE_TABLE: {
			auto &base = ref.Cast<BaseTableRef>();
			if (request.kind != RenameKind::COLUMN && NamesRenamedRelation(base.GetQualifiedName())) {
				if (base.alias.empty()) {
					base.alias = base.Table();
				}
				base.SetTable(request.new_name);
			}
			break;
		}
		case TableReferenceType::JOIN: {
			auto &join = ref.Cast<JoinRef>();
			VisitRef(*join.left, depth, alias_shadowed);
			VisitRef(*join.right, depth, alias_shadowed);
			if (join.condition) {
				VisitExpression(*join.condition, depth, alias_shadowed);
			}
			break;
		}
		case TableReferenceType::SUBQUERY:
			VisitNode(*ref.Cast<SubqueryRef>().subquery->node, depth, alias_shadowed);
			break;
		case TableReferenceType::TABLE_FUNCTION: {
			auto &table_function = ref.Cast<TableFunctionRef>();
			if (table_function.subquery) {
				VisitNode(*table_function.subquery->node, depth, alias_shadowed);
			}
			ParsedExpressionIterator::EnumerateChildren(*table_function.function, [&](ParsedExpression &child) {
				VisitExpression(child, depth, alias_shadowed);
			});
			break;
		}
		case TableReferenceType::EXPRESSION_LIST:
			for (auto &row : ref.Cast<ExpressionListRef>().values) {
				for (auto &value : row) {
					VisitExpression(*value, depth, alias_shadowed);
				}
			}
			break;
		default:
			break;
		}
	}
};

struct AffectedPolicy {
	RLSTableKey key;
	RLSPolicy before;
	RLSPolicy after;
	vector<idx_t> using_columns;
	vector<idx_t> check_columns;
};

optional_ptr<TableCatalogEntry> FindTable(ClientContext &context, const RLSTableKey &key) {
	auto database = RLSFindDatabase(context, key.catalog_oid);
	if (!database) {
		return nullptr;
	}
	return Catalog::GetEntry<TableCatalogEntry>(
	    context, QualifiedName(database->GetName(), Identifier(key.schema), Identifier(key.table)),
	    OnEntryNotFound::RETURN_NULL);
}

//! The expression as enforcement binds it, and the columns of the table it reads.
vector<idx_t> BoundColumns(ClientContext &context, const RLSTableKey &key, TableCatalogEntry &table,
                           const string &expression, optional_ptr<RLSPolicyNames> names = nullptr) {
	if (expression.empty()) {
		return {};
	}
	auto qualified = RLSQualifyPolicyExpression(context, expression, table.ParentCatalog(), key.schema,
	                                            RLSNameResolution::RECORDED, names);
	return BindRLSExpression(context, qualified, key.table, table.GetColumns(), true).referenced_columns;
}

[[noreturn]] void RefuseRename(ClientContext &context, const AffectedPolicy &policy, const string &why) {
	throw DependencyException(StringUtil::Format(
	    "Cannot follow this rename in policy \"%s\" on table %s: %s. Drop the policy with drop_policy() first, "
	    "and create it again afterwards.",
	    policy.before.name, RLSTableKeyName(context, policy.key), why));
}

string Rewrite(ClientContext &context, const RLSTableKey &key, const RenameRequest &request, const string &expression,
               AffectedPolicy &policy) {
	if (expression.empty()) {
		return expression;
	}
	auto parsed = Parser::ParseExpressionList(expression, RLSPolicyParserOptions(context));
	if (parsed.size() != 1) {
		RefuseRename(context, policy, "its expression does not parse back");
	}
	PolicyRenamer renamer(context, key.catalog_oid, request, Identifier(key.table));
	renamer.VisitExpression(*parsed[0], 0, false);
	if (renamer.column_in_subquery) {
		RefuseRename(context, policy,
		             "column \"" + request.column.GetIdentifierName() +
		                 "\" is named inside a subquery, where it may belong to the subquery's own table");
	}
	return parsed[0]->ToString();
}

void ExecuteRename(ClientContext &context, AlterInfo &info) {
	RenameRequest request;
	auto follows = TryReadRequest(context, info, request);
	auto &state = RLSTransactionState::Get(context);
	vector<AffectedPolicy> affected;
	bool has_renamed_state = false;
	RLSTableState renamed_state;
	if (follows) {
		for (auto &listed : state.List(context)) {
			auto &key = listed.first;
			auto own = request.kind == RenameKind::TABLE && key == request.Key();
			if (own && (listed.second.enabled || !listed.second.policies.empty())) {
				has_renamed_state = true;
				renamed_state = listed.second;
			}
			if (request.kind == RenameKind::TABLE && key == request.NewKey() &&
			    (listed.second.enabled || !listed.second.policies.empty())) {
				// State with no table under that name - left by an earlier build's drop, or by a DuckDB
				// without the extension dropping it; renaming onto it would merge it with this table's,
				// and a leftover permissive policy would widen what it grants.
				throw DependencyException(StringUtil::Format(
				    "Cannot rename %s to \"%s\": row-level security still keeps state under that name, from a "
				    "table that had it before. Release it with drop_policy() and disable_rls() first.",
				    RLSTableKeyName(context, request.Key()), request.new_name.GetIdentifierName()));
			}
			if (listed.second.policies.empty()) {
				continue;
			}
			auto table = FindTable(context, key);
			if (!table) {
				continue;
			}
			for (auto &policy : listed.second.policies) {
				AffectedPolicy candidate {key, policy, policy, {}, {}};
				RLSPolicyNames names;
				try {
					candidate.using_columns = BoundColumns(context, key, *table, policy.using_expr, names);
					candidate.check_columns = BoundColumns(context, key, *table, policy.check_expr, names);
				} catch (Exception &) {
					// It no longer binds, and already refuses every query on its table.
					continue;
				}
				auto names_relation = false;
				for (auto &entry : names.entries) {
					auto &object = entry.get();
					names_relation = names_relation || request.IsRelation(object.ParentCatalog().GetOid(),
					                                                      object.ParentSchema().name, object.name);
				}
				auto renames_own_column = request.kind == RenameKind::COLUMN && key == request.Key();
				if (request.kind == RenameKind::COLUMN && names_relation && !renames_own_column) {
					throw DependencyException(StringUtil::Format(
					    "Cannot rename column \"%s\" of %s because policy \"%s\" on table %s reads that table. Drop "
					    "the policy with drop_policy() first, and create it again afterwards.",
					    request.column.GetIdentifierName(), RLSTableKeyName(context, request.Key()), policy.name,
					    RLSTableKeyName(context, key)));
				}
				if (!own && !names_relation && !renames_own_column) {
					continue;
				}
				candidate.after.using_expr = Rewrite(context, key, request, policy.using_expr, candidate);
				candidate.after.check_expr = Rewrite(context, key, request, policy.check_expr, candidate);
				affected.push_back(std::move(candidate));
			}
		}
	}

	idx_t table_oid = DConstants::INVALID_INDEX;
	if (has_renamed_state) {
		auto table = FindTable(context, request.Key());
		if (table) {
			table_oid = table->oid;
		}
	}
	auto &catalog = Catalog::GetCatalog(context, info.GetQualifiedName().Catalog());
	catalog.Alter(context, info);
	if (!follows || (affected.empty() && !has_renamed_state)) {
		return;
	}

	// Every re-filed policy must read exactly what it read before, bound against the catalog as the
	// rename left it; anything else aborts the statement, and the rename with it.
	for (auto &policy : affected) {
		auto key = policy.key;
		if (request.kind == RenameKind::TABLE && key == request.Key()) {
			key = request.NewKey();
		}
		auto table = FindTable(context, key);
		bool same = false;
		if (table) {
			try {
				same = BoundColumns(context, key, *table, policy.after.using_expr) == policy.using_columns &&
				       BoundColumns(context, key, *table, policy.after.check_expr) == policy.check_columns;
			} catch (Exception &) {
				same = false;
			}
		}
		if (!same) {
			RefuseRename(context, policy, "rewritten, it would no longer read the same columns");
		}
	}

	// The policies come out meaning what they meant, so a write planned under them and still open is
	// not one to conflict with: see RLSTransactionState::Push.
	for (auto &policy : affected) {
		RLSOperation drop;
		drop.type = RLSOperationType::DROP_POLICY;
		drop.key = policy.key;
		drop.policy_name = policy.before.name;
		state.Push(context, std::move(drop), false);
	}
	if (has_renamed_state && renamed_state.enabled) {
		RLSOperation disable;
		disable.type = RLSOperationType::DISABLE_TABLE;
		disable.key = request.Key();
		state.Push(context, std::move(disable), false);
		RLSOperation enable;
		enable.type = RLSOperationType::ENABLE_TABLE;
		enable.key = request.NewKey();
		state.Push(context, std::move(enable), false);
		// Push holds the policy change by now, which is what ProtectRenamedTo requires.
		RLSPolicyStore::Get(context).ProtectRenamedTo(request.NewKey());
	}
	if (has_renamed_state && table_oid != DConstants::INVALID_INDEX) {
		state.RecordRename(RLSRename {request.Key(), request.NewKey(), table_oid});
	}
	for (auto &policy : affected) {
		RLSOperation add;
		add.type = RLSOperationType::ADD_POLICY;
		add.key = policy.key;
		if (request.kind == RenameKind::TABLE && add.key == request.Key()) {
			add.key = request.NewKey();
		}
		add.policy = policy.after;
		state.Push(context, std::move(add), false);
	}
}

struct RLSRenameData : public TableFunctionData {
	explicit RLSRenameData(unique_ptr<AlterInfo> info_p) : info(std::move(info_p)) {
	}
	unique_ptr<AlterInfo> info;

	unique_ptr<FunctionData> Copy() const override {
		return make_uniq<RLSRenameData>(info->Copy());
	}
	bool Equals(const FunctionData &other) const override {
		return this == &other;
	}
};

struct RLSRenameState : public GlobalTableFunctionState {
	bool done = false;
};

unique_ptr<GlobalTableFunctionState> RLSRenameInit(ClientContext &, TableFunctionInitInput &) {
	return make_uniq<RLSRenameState>();
}

void RLSRenameFunction(ClientContext &context, TableFunctionInput &data, DataChunk &output) {
	auto &state = data.global_state->Cast<RLSRenameState>();
	output.SetCardinality(0);
	if (state.done) {
		return;
	}
	state.done = true;
	ExecuteRename(context, *data.bind_data->Cast<RLSRenameData>().info);
}

} // namespace

bool RLSIsPolicyFollowedRename(const AlterInfo &info) {
	if (info.type == AlterType::ALTER_TABLE) {
		auto type = info.Cast<AlterTableInfo>().alter_table_type;
		return type == AlterTableType::RENAME_TABLE || type == AlterTableType::RENAME_COLUMN;
	}
	return info.type == AlterType::ALTER_VIEW &&
	       info.Cast<AlterViewInfo>().alter_view_type == AlterViewType::RENAME_VIEW;
}

unique_ptr<LogicalOperator> RLSPlanPolicyFollowedRename(PlannerExtensionInput &input, unique_ptr<AlterInfo> info) {
	TableFunction function("rls_rename", {}, RLSRenameFunction, nullptr, RLSRenameInit);
	auto get =
	    make_uniq<LogicalGet>(input.binder.GenerateTableIndex(), function, make_uniq<RLSRenameData>(std::move(info)),
	                          vector<LogicalType> {LogicalType::BOOLEAN}, vector<Identifier> {Identifier("Success")});
	get->AddColumnId(0);
	get->ResolveOperatorTypes();
	return std::move(get);
}

} // namespace duckdb
