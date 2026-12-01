//===----------------------------------------------------------------------===//
//                         RLS Extension
//
// rls/policy_qualify.hpp
//
// Policy expressions name tables, functions, operators and types. DuckDB resolves an unqualified
// name through the temp catalog first, then the connection's search_path, then the system catalog,
// so a policy left as written means whatever those names resolve to for the connection running the
// query: a CREATE TEMP TABLE, a CREATE MACRO lower(x) or a SET search_path would change what it
// grants. Each name is therefore resolved once, when the policy is created, and written back fully
// qualified, as PostgreSQL binds a policy to the objects it named at creation time.
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb.hpp"
#include "duckdb/parser/parser_options.hpp"

namespace duckdb {

class Catalog;
class CatalogEntry;
class ClientContext;

enum class RLSNameResolution : uint8_t {
	//! At create_policy, producing the form that is stored. A name is looked up in the table's own
	//! schema, then its database's default schema, then the creating connection's search_path, then
	//! the system catalog - the names a view stored next to the table would see, minus the temp
	//! catalog. An object of the table's own database is written schema.name, since that database's
	//! alias is whatever it is attached under; any other is written database.schema.name.
	AT_CREATION,
	//! Before a stored policy is bound, producing database.schema.name throughout. schema.name is
	//! looked up in the table's own database, under its current alias. A bare name - in a policy
	//! recorded before names were qualified - is looked up in the table's own schema and its
	//! database's default schema, with no connection's search_path involved, and functions and types
	//! among the built-ins first, so that a macro created since cannot take a built-in's place.
	//! Each scalar subquery is also wrapped so that it fails on a second row, whatever the
	//! connection's scalar_subquery_error_on_multiple_rows says.
	RECORDED
};

//! What a policy expression names, as RLSQualifyPolicyExpression resolved it.
struct RLSPolicyNames {
	//! The catalog entries it reads or calls, outside the system catalog.
	vector<reference<CatalogEntry>> entries;
	//! The column names it uses without saying which table they belong to.
	vector<Identifier> bare_columns;
};

//! Rewrites every catalog name in a policy expression as described above and returns the expression
//! as SQL. A name that resolves to nothing persistent - a temporary object, or nothing at all - is
//! refused rather than left to resolve at query time. With `names`, also reports what it resolved.
string RLSQualifyPolicyExpression(ClientContext &context, const string &expression, Catalog &table_catalog,
                                  const string &table_schema, RLSNameResolution resolution,
                                  optional_ptr<RLSPolicyNames> names = nullptr);

//! The options a stored policy, or SQL rendered from one, is parsed with: the connection's, except
//! for the settings that change what an expression means - integer_division,
//! regex_match_operator_semantics and the identifier case - which are DuckDB's defaults. A
//! connection's SET would otherwise change what every policy it is subject to grants.
ParserOptions RLSPolicyParserOptions(ClientContext &context);

//! The expression as rls_policies() shows it: built-ins without their system.main qualification and
//! operators written as operators, the way DuckDB shows a view's SQL. Every other name keeps its
//! database and schema, which is what tells a reader what the policy reads. For display only: what
//! is enforced is the stored, fully qualified expression.
string RLSDisplayPolicyExpression(ClientContext &context, const string &expression);

} // namespace duckdb
