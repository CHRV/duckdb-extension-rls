#pragma once

#include "duckdb/parser/parser_extension.hpp"

namespace duckdb {

//! Recognises the policy statement syntax that DuckDB's own grammar rejects:
//!
//!     CREATE POLICY <name> ON <table>
//!         [ AS { PERMISSIVE | RESTRICTIVE } ]
//!         [ FOR { ALL | SELECT | INSERT | UPDATE | DELETE } ]
//!         [ USING ( <expression> ) ]
//!         [ WITH CHECK ( <expression> ) ]
//!
//!     ALTER TABLE <table> { ENABLE | DISABLE } ROW LEVEL SECURITY
//!
//! A parser extension only runs on statements the main grammar fails to parse, which is why
//! DROP POLICY is not here: DuckDB's grammar accepts it and rejects it later, so it never reaches
//! an extension. Use drop_policy() for removal.
class RLSParserExtension : public ParserExtension {
public:
	RLSParserExtension();
};

} // namespace duckdb
