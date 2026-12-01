#include "rls/policy_qualify.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/catalog/catalog_entry/schema_catalog_entry.hpp"
#include "duckdb/catalog/catalog_search_path.hpp"
#include "duckdb/catalog/entry_lookup_info.hpp"
#include "duckdb/common/enum_util.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/client_data.hpp"
#include "duckdb/main/database_manager.hpp"
#include "duckdb/parser/expression/list.hpp"
#include "duckdb/parser/parsed_expression_iterator.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/query_node/list.hpp"
#include "duckdb/parser/statement/select_statement.hpp"
#include "duckdb/parser/tableref/list.hpp"
#include "duckdb/planner/expression_binder.hpp"

namespace duckdb {

namespace {

struct SearchLocation {
	Identifier catalog;
	Identifier schema;
};

//! The places an unqualified name is looked up in, in order. The temp catalog is never one of them.
struct NameSearchPath {
	vector<SearchLocation> relations;
	vector<SearchLocation> functions;
};

bool IsTemporaryCatalog(const Identifier &catalog) {
	return catalog == Identifier::TempCatalog();
}

void AddLocation(ClientContext &context, vector<SearchLocation> &locations, Identifier catalog, Identifier schema) {
	if (catalog.empty() || IsInvalidCatalog(catalog.GetIdentifierName())) {
		catalog = Identifier(DatabaseManager::GetDefaultDatabase(context));
	}
	if (IsTemporaryCatalog(catalog)) {
		return;
	}
	if (schema.empty() || schema == Identifier::InvalidSchema()) {
		auto target = Catalog::GetCatalogEntry(context, catalog);
		if (!target) {
			return;
		}
		auto default_schema = target->GetDefaultSchema();
		schema = default_schema ? *default_schema : Identifier::DefaultSchema();
	}
	for (auto &existing : locations) {
		if (existing.catalog == catalog && existing.schema == schema) {
			return;
		}
	}
	locations.push_back(SearchLocation {std::move(catalog), std::move(schema)});
}

NameSearchPath BuildSearchPath(ClientContext &context, Catalog &table_catalog, const string &table_schema,
                               RLSNameResolution resolution) {
	vector<SearchLocation> own;
	AddLocation(context, own, table_catalog.GetName(), Identifier(table_schema));
	AddLocation(context, own, table_catalog.GetName(), Identifier::InvalidSchema());

	NameSearchPath result;
	vector<SearchLocation> system;
	AddLocation(context, system, Identifier::SystemCatalog(), Identifier::DefaultSchema());
	if (resolution == RLSNameResolution::AT_CREATION) {
		result.relations = own;
		for (auto &path : ClientData::Get(context).catalog_search_path->GetSetPaths()) {
			if (path.GetCatalog() == Identifier::SystemCatalog()) {
				continue;
			}
			AddLocation(context, result.relations, path.GetCatalog(), path.GetSchema());
		}
		AddLocation(context, result.relations, Identifier::InvalidCatalog(), Identifier::InvalidSchema());
		AddLocation(context, result.relations, Identifier::SystemCatalog(), Identifier::DefaultSchema());
		result.functions = result.relations;
	} else {
		result.relations = own;
		AddLocation(context, result.relations, Identifier::SystemCatalog(), Identifier::DefaultSchema());
		result.functions = system;
		for (auto &location : own) {
			AddLocation(context, result.functions, location.catalog, location.schema);
		}
	}
	return result;
}

optional_ptr<CatalogEntry> TryLookup(ClientContext &context, CatalogType type, const Identifier &catalog,
                                     const Identifier &schema, const Identifier &name) {
	if (IsTemporaryCatalog(catalog) || !Catalog::GetCatalogEntry(context, catalog)) {
		return nullptr;
	}
	try {
		return Catalog::GetEntry(context, EntryLookupInfo(type, QualifiedName(catalog, schema, name)),
		                         OnEntryNotFound::RETURN_NULL);
	} catch (CatalogException &) {
		// A schema that does not exist in that catalog: not here, so the next place is tried.
		return nullptr;
	}
}

const char *DescribeKind(CatalogType type) {
	switch (type) {
	case CatalogType::TABLE_ENTRY:
		return "table or view";
	case CatalogType::TABLE_FUNCTION_ENTRY:
		return "table function";
	case CatalogType::TYPE_ENTRY:
		return "type";
	default:
		return "function";
	}
}

class PolicyNameQualifier {
public:
	PolicyNameQualifier(ClientContext &context, Catalog &own_catalog, RLSNameResolution resolution,
	                    NameSearchPath search_path, const string &expression, optional_ptr<RLSPolicyNames> names)
	    : context(context), own_catalog(own_catalog), resolution(resolution), search_path(std::move(search_path)),
	      expression(expression), names(names) {
	}

	void VisitExpression(ParsedExpression &expr) {
		switch (expr.GetExpressionClass()) {
		case ExpressionClass::FUNCTION: {
			auto &function = expr.Cast<FunctionExpression>();
			if (ExpressionBinder::IsUnnestFunction(function.FunctionName())) {
				// The binder takes these by name before it looks anything up, so nothing can mask them,
				// and they are in no catalog to be qualified with.
				break;
			}
			Qualify(function.GetQualifiedNameMutable(), CatalogType::SCALAR_FUNCTION_ENTRY);
			// Rendered infix, an operator carries no qualification: `a || b` would resolve again at
			// query time. Called by its qualified name it means the operator it meant here.
			function.IsOperatorMutable() = false;
			break;
		}
		case ExpressionClass::WINDOW:
			Qualify(expr.Cast<WindowExpression>().GetQualifiedNameMutable(), CatalogType::SCALAR_FUNCTION_ENTRY);
			break;
		case ExpressionClass::CAST:
			// The target type is not one of a cast's children.
			VisitExpression(expr.Cast<CastExpression>().TargetTypeMutable());
			break;
		case ExpressionClass::TYPE: {
			auto &name = expr.Cast<TypeExpression>().GetQualifiedNameMutable();
			// A built-in type wins over a user type of the same name wherever that one is created, so it
			// needs no qualification - and LIST, STRUCT or MAP written with one would not parse back.
			if (name.Path().size() == 1 && TryLookup(context, CatalogType::TYPE_ENTRY, Identifier::SystemCatalog(),
			                                         Identifier::DefaultSchema(), name.Name())) {
				break;
			}
			Qualify(name, CatalogType::TYPE_ENTRY);
			break;
		}
		case ExpressionClass::SUBQUERY:
			// Its operand (the left side of IN or ANY) is a child; the query is not.
			VisitStatement(*expr.Cast<SubqueryExpression>().SubqueryMutable());
			break;
		case ExpressionClass::COLUMN_REF: {
			auto &column_names = expr.Cast<ColumnRefExpression>().ColumnNames();
			if (names && column_names.size() == 1) {
				names->bare_columns.push_back(column_names[0]);
			}
			break;
		}
		default:
			break;
		}
		ParsedExpressionIterator::EnumerateChildren(expr, [&](ParsedExpression &child) { VisitExpression(child); });
	}

private:
	ClientContext &context;
	Catalog &own_catalog;
	RLSNameResolution resolution;
	NameSearchPath search_path;
	const string &expression;
	optional_ptr<RLSPolicyNames> names;
	//! The CTE names visible from where the walk is, innermost last.
	vector<Identifier> cte_scope;

	void VisitStatement(SelectStatement &statement) {
		VisitNode(*statement.node);
	}

	void VisitExpressionSlot(unique_ptr<ParsedExpression> &expr) {
		if (expr) {
			VisitExpression(*expr);
		}
	}

	void VisitNode(QueryNode &node) {
		auto scope_size = cte_scope.size();
		for (auto &cte : node.cte_map.map) {
			cte_scope.push_back(cte.first);
		}
		for (auto &cte : node.cte_map.map) {
			auto &info = *cte.second;
			if (info.query_node) {
				VisitNode(*info.query_node);
			}
			for (auto &target : info.key_targets) {
				VisitExpressionSlot(target);
			}
			for (auto &aggregate : info.payload_aggregates) {
				VisitExpressionSlot(aggregate);
			}
		}
		ParsedExpressionIterator::EnumerateQueryNodeModifiers(
		    node, [&](unique_ptr<ParsedExpression> &child) { VisitExpressionSlot(child); });
		switch (node.type) {
		case QueryNodeType::SELECT_NODE: {
			auto &select = node.Cast<SelectNode>();
			for (auto &item : select.select_list) {
				VisitExpressionSlot(item);
			}
			for (auto &group : select.groups.group_expressions) {
				VisitExpressionSlot(group);
			}
			VisitExpressionSlot(select.where_clause);
			VisitExpressionSlot(select.having);
			VisitExpressionSlot(select.qualify);
			if (select.from_table) {
				VisitRef(*select.from_table);
			}
			break;
		}
		case QueryNodeType::SET_OPERATION_NODE:
			for (auto &child : node.Cast<SetOperationNode>().children) {
				VisitNode(*child);
			}
			break;
		case QueryNodeType::RECURSIVE_CTE_NODE: {
			auto &recursive = node.Cast<RecursiveCTENode>();
			cte_scope.push_back(recursive.ctename);
			VisitNode(*recursive.left);
			VisitNode(*recursive.right);
			break;
		}
		default:
			throw NotImplementedException("RLS policy expression '%s' contains a statement that is not a query",
			                              expression);
		}
		cte_scope.resize(scope_size);
	}

	void VisitRef(TableRef &ref) {
		switch (ref.type) {
		case TableReferenceType::BASE_TABLE: {
			auto &base = ref.Cast<BaseTableRef>();
			auto &name = base.GetQualifiedNameMutable();
			if (name.Path().size() == 1 && InCTEScope(name.Name())) {
				break;
			}
			Qualify(name, CatalogType::TABLE_ENTRY);
			break;
		}
		case TableReferenceType::JOIN: {
			auto &join = ref.Cast<JoinRef>();
			VisitRef(*join.left);
			VisitRef(*join.right);
			VisitExpressionSlot(join.condition);
			break;
		}
		case TableReferenceType::SUBQUERY:
			VisitStatement(*ref.Cast<SubqueryRef>().subquery);
			break;
		case TableReferenceType::TABLE_FUNCTION: {
			auto &table_function = ref.Cast<TableFunctionRef>();
			if (table_function.subquery) {
				VisitStatement(*table_function.subquery);
			}
			if (table_function.function->GetExpressionClass() != ExpressionClass::FUNCTION) {
				throw NotImplementedException("RLS policy expression '%s' calls a table function in an unexpected way",
				                              expression);
			}
			auto &function = table_function.function->Cast<FunctionExpression>();
			Qualify(function.GetQualifiedNameMutable(), CatalogType::TABLE_FUNCTION_ENTRY);
			ParsedExpressionIterator::EnumerateChildren(function,
			                                            [&](ParsedExpression &child) { VisitExpression(child); });
			break;
		}
		case TableReferenceType::EXPRESSION_LIST:
			for (auto &row : ref.Cast<ExpressionListRef>().values) {
				for (auto &value : row) {
					VisitExpressionSlot(value);
				}
			}
			break;
		case TableReferenceType::EMPTY_FROM:
			break;
		default:
			// PIVOT and the like resolve names of their own; refusing beats leaving one unqualified.
			throw NotImplementedException("RLS policy expression '%s' uses a FROM clause form that a policy does "
			                              "not support (%s)",
			                              expression, EnumUtil::ToString(ref.type));
		}
	}

	bool InCTEScope(const Identifier &name) const {
		for (auto &cte : cte_scope) {
			if (cte == name) {
				return true;
			}
		}
		return false;
	}

	void Qualify(QualifiedName &name, CatalogType type) {
		auto &path = name.Path();
		if (path.size() >= 3 && IsTemporaryCatalog(name.Catalog())) {
			RefuseTemporary(name, type);
		}
		if (path.size() == 2 && IsTemporaryCatalog(path[0])) {
			RefuseTemporary(name, type);
		}
		optional_ptr<CatalogEntry> entry;
		if (path.size() > 3) {
			// A nested schema path is taken as written.
			return;
		} else if (path.size() == 3) {
			entry = TryLookup(context, type, name.Catalog(), name.Schema(), name.Name());
			if (resolution == RLSNameResolution::RECORDED) {
				// Already in the form the binder gets; looked up only to report it, and a name that no
				// longer resolves is left for the binder to refuse.
				Record(entry);
				return;
			}
		} else if (path.size() == 2) {
			entry = LookupSchemaQualified(name, type);
		} else {
			auto &locations = type == CatalogType::TABLE_ENTRY ? search_path.relations : search_path.functions;
			for (auto &location : locations) {
				entry = TryLookup(context, type, location.catalog, location.schema, name.Name());
				if (entry) {
					break;
				}
			}
		}
		if (!entry) {
			throw BinderException("RLS policy expression '%s' names %s '%s', which is not a persistent catalog "
			                      "object visible from the protected table. A policy cannot rely on temporary "
			                      "objects; qualify the name if it lives elsewhere.",
			                      expression, DescribeKind(type), name.ToString());
		}
		if (resolution == RLSNameResolution::AT_CREATION) {
			RefuseBodyBoundElsewhere(*entry);
		}
		Record(entry);
		name = Render(*entry);
	}

	//! A view's or a macro's body is bound by DuckDB's own rules each time it is used, temp catalog and
	//! search_path first, and can read a table dropped and created again under it: whatever a policy
	//! qualifies, what the body names stays open to that. Built-in macros live in the system catalog,
	//! which nothing can be created in, and are not refused. A policy recorded before this was refused
	//! keeps working: refusing it at query time would make its table unreadable on upgrade.
	void RefuseBodyBoundElsewhere(CatalogEntry &entry) {
		if (entry.ParentCatalog().GetName() == Identifier::SystemCatalog()) {
			return;
		}
		const char *kind = nullptr;
		switch (entry.type) {
		case CatalogType::VIEW_ENTRY:
			kind = "view";
			break;
		case CatalogType::MACRO_ENTRY:
		case CatalogType::TABLE_MACRO_ENTRY:
			kind = "macro";
			break;
		default:
			return;
		}
		throw BinderException("RLS policy expression '%s' uses the %s '%s'. DuckDB binds a %s's body each time it is "
		                      "used, temporary objects and the search_path first, so what it returns could change "
		                      "under the policy. Write what it does into the policy itself, reading tables directly.",
		                      expression, kind, entry.name.GetIdentifierName(), kind);
	}

	void Record(optional_ptr<CatalogEntry> entry) {
		if (names && entry && entry->ParentCatalog().GetName() != Identifier::SystemCatalog()) {
			names->entries.push_back(*entry);
		}
	}

	//! `a.b`. Stored policies write the objects of the protected table's own database this way, so
	//! schema a of that database is looked in first and, when it exists, is the only place looked in:
	//! a database attached under the name a must not be able to stand in for it. Otherwise it is read
	//! as DuckDB reads it, a schema on the search path or else database a.
	optional_ptr<CatalogEntry> LookupSchemaQualified(const QualifiedName &name, CatalogType type) {
		auto &qualifier = name.Path()[0];
		if (own_catalog.GetSchema(context, EntryLookupInfo(CatalogType::SCHEMA_ENTRY, QualifiedName(qualifier)),
		                          OnEntryNotFound::RETURN_NULL)) {
			return TryLookup(context, type, own_catalog.GetName(), qualifier, name.Name());
		}
		if (resolution == RLSNameResolution::AT_CREATION) {
			auto &locations = type == CatalogType::TABLE_ENTRY ? search_path.relations : search_path.functions;
			for (auto &location : locations) {
				auto entry = TryLookup(context, type, location.catalog, qualifier, name.Name());
				if (entry) {
					return entry;
				}
			}
		}
		auto target = Catalog::GetCatalogEntry(context, qualifier);
		if (!target) {
			return nullptr;
		}
		auto default_schema = target->GetDefaultSchema();
		return TryLookup(context, type, qualifier, default_schema ? *default_schema : Identifier::DefaultSchema(),
		                 name.Name());
	}

	//! How a resolved name is written. A stored policy names the objects of its own table's database
	//! by schema only, since that database's alias is whatever it is attached under this time; the
	//! form handed to the binder always says which database, under its current alias.
	QualifiedName Render(CatalogEntry &entry) {
		auto full = entry.ParentSchema().GetQualifiedName(entry.name);
		if (resolution == RLSNameResolution::AT_CREATION && &entry.ParentCatalog() == &own_catalog &&
		    full.Path().size() == 3) {
			return QualifiedName(vector<Identifier> {full.Path()[1]}, full.Name());
		}
		return full;
	}

	[[noreturn]] void RefuseTemporary(const QualifiedName &name, CatalogType type) {
		throw BinderException("RLS policy expression '%s' names the temporary %s '%s'. A policy outlives the "
		                      "connection that would own it, so it cannot rely on temporary objects.",
		                      expression, DescribeKind(type), name.ToString());
	}
};

bool IsBuiltin(const QualifiedName &name) {
	return name.Path().size() == 3 && name.Catalog() == Identifier::SystemCatalog() &&
	       name.Schema() == Identifier::DefaultSchema();
}

bool IsOperatorName(const Identifier &name) {
	auto &text = name.GetIdentifierName();
	if (text.empty()) {
		return false;
	}
	for (auto c : text) {
		if (StringUtil::CharacterIsAlphaNumeric(c) || c == '_') {
			return false;
		}
	}
	return true;
}

void StripBuiltinQualification(ParsedExpression &expr) {
	switch (expr.GetExpressionClass()) {
	case ExpressionClass::FUNCTION: {
		auto &function = expr.Cast<FunctionExpression>();
		if (IsBuiltin(function.GetQualifiedName())) {
			auto name = function.FunctionName();
			auto argument_count = function.GetArguments().size();
			function.SetQualifiedName(QualifiedName(name));
			if (IsOperatorName(name) && (argument_count == 1 || argument_count == 2) && !function.Distinct() &&
			    !function.Filter() && (!function.OrderBy() || function.OrderBy()->orders.empty())) {
				function.IsOperatorMutable() = true;
			}
		}
		break;
	}
	case ExpressionClass::WINDOW: {
		auto &window = expr.Cast<WindowExpression>();
		if (IsBuiltin(window.GetQualifiedName())) {
			window.SetQualifiedName(QualifiedName(window.GetQualifiedName().Name()));
		}
		break;
	}
	case ExpressionClass::CAST:
		StripBuiltinQualification(expr.Cast<CastExpression>().TargetTypeMutable());
		break;
	case ExpressionClass::TYPE: {
		auto &type = expr.Cast<TypeExpression>();
		if (IsBuiltin(type.GetQualifiedName())) {
			type.SetQualifiedName(QualifiedName(type.GetQualifiedName().Name()));
		}
		break;
	}
	case ExpressionClass::SUBQUERY: {
		auto &node = *expr.Cast<SubqueryExpression>().SubqueryMutable()->node;
		ParsedExpressionIterator::EnumerateQueryNodeChildren(
		    node, [&](unique_ptr<ParsedExpression> &child) { StripBuiltinQualification(*child); },
		    [&](TableRef &ref) {
			    if (ref.type != TableReferenceType::TABLE_FUNCTION) {
				    return;
			    }
			    auto &function = *ref.Cast<TableFunctionRef>().function;
			    if (function.GetExpressionClass() == ExpressionClass::FUNCTION &&
			        IsBuiltin(function.Cast<FunctionExpression>().GetQualifiedName())) {
				    auto &call = function.Cast<FunctionExpression>();
				    call.SetQualifiedName(QualifiedName(call.FunctionName()));
			    }
		    });
		break;
	}
	default:
		break;
	}
	ParsedExpressionIterator::EnumerateChildren(expr,
	                                            [&](ParsedExpression &child) { StripBuiltinQualification(child); });
}

//! A scalar subquery that returns several rows is an error in DuckDB, unless the querying connection
//! has SET scalar_subquery_error_on_multiple_rows = false, in which case it answers with any one of
//! them - and a policy would grant on whichever came first. Each one is wrapped so that it counts its
//! own rows and fails on a second, whatever the setting: an ungrouped aggregate always returns
//! exactly one row, which the setting does not apply to. first(COLUMNS(*)) keeps a subquery of two
//! columns the error it was. The names are written qualified, as the walk above would have.
unique_ptr<SelectStatement> GuardedScalarSubquery(ClientContext &context, unique_ptr<SelectStatement> subquery) {
	Parser parser(RLSPolicyParserOptions(context));
	parser.ParseQuery("SELECT CASE WHEN system.main.count_star() > 1 THEN system.main.error('a scalar subquery in a "
	                  "row-level security policy returned more than one row') ELSE system.main.first(COLUMNS(*)) "
	                  "END FROM (SELECT 1) AS __rls_single");
	auto guard = unique_ptr_cast<SQLStatement, SelectStatement>(std::move(parser.statements[0]));
	auto &from = guard->node->Cast<SelectNode>().from_table;
	from->Cast<SubqueryRef>().subquery = std::move(subquery);
	return guard;
}

void GuardScalarSubqueries(ClientContext &context, ParsedExpression &expr) {
	if (expr.GetExpressionClass() == ExpressionClass::SUBQUERY) {
		auto &subquery = expr.Cast<SubqueryExpression>();
		ParsedExpressionIterator::EnumerateQueryNodeChildren(
		    *subquery.SubqueryMutable()->node,
		    [&](unique_ptr<ParsedExpression> &child) { GuardScalarSubqueries(context, *child); }, [](TableRef &) {});
		if (subquery.GetSubqueryType() == SubqueryType::SCALAR) {
			subquery.SubqueryMutable() = GuardedScalarSubquery(context, std::move(subquery.SubqueryMutable()));
		}
	}
	ParsedExpressionIterator::EnumerateChildren(
	    expr, [&](ParsedExpression &child) { GuardScalarSubqueries(context, child); });
}

} // namespace

ParserOptions RLSPolicyParserOptions(ClientContext &context) {
	auto options = context.GetParserOptions();
	ParserOptions defaults;
	options.identifier_case_mode = defaults.identifier_case_mode;
	options.integer_division = defaults.integer_division;
	options.regex_match_operator_semantics = defaults.regex_match_operator_semantics;
	return options;
}

string RLSDisplayPolicyExpression(ClientContext &context, const string &expression) {
	try {
		auto parsed = Parser::ParseExpressionList(expression, RLSPolicyParserOptions(context));
		if (parsed.size() != 1) {
			return expression;
		}
		StripBuiltinQualification(*parsed[0]);
		return parsed[0]->ToString();
	} catch (std::exception &) {
		// Display only: a recorded expression this build cannot parse is shown as it was recorded.
		return expression;
	}
}

string RLSQualifyPolicyExpression(ClientContext &context, const string &expression, Catalog &table_catalog,
                                  const string &table_schema, RLSNameResolution resolution,
                                  optional_ptr<RLSPolicyNames> names) {
	// At creation the text is read the way its author's connection reads SQL, and what it meant is
	// then written down in a form no setting changes: `/` as a call to the function it resolved to,
	// `~` as the regexp function it stood for. A stored policy is read with DuckDB's defaults.
	auto options =
	    resolution == RLSNameResolution::AT_CREATION ? context.GetParserOptions() : RLSPolicyParserOptions(context);
	auto parsed = Parser::ParseExpressionList(expression, options);
	if (parsed.size() != 1) {
		throw BinderException("RLS policy expression must be a single expression, got %llu in '%s'",
		                      (uint64_t)parsed.size(), expression);
	}
	PolicyNameQualifier qualifier(context, table_catalog, resolution,
	                              BuildSearchPath(context, table_catalog, table_schema, resolution), expression, names);
	qualifier.VisitExpression(*parsed[0]);
	if (resolution == RLSNameResolution::RECORDED) {
		GuardScalarSubqueries(context, *parsed[0]);
	}
	return parsed[0]->ToString();
}

} // namespace duckdb
