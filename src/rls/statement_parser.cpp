#include "rls/statement_parser.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "rls/policy_functions.hpp"
#include "rls/policy_store.hpp"

namespace duckdb {

namespace {

//===--------------------------------------------------------------------===//
// Scanner
//===--------------------------------------------------------------------===//

bool IsNameChar(char c) {
	return StringUtil::CharacterIsAlpha(c) || StringUtil::CharacterIsDigit(c) || c == '_' || c == '$';
}

//! Just enough scanning to recognise the statement forms above. Expressions are not parsed here:
//! their source text is handed to the policy store, which binds them against the table.
class StatementScanner {
public:
	explicit StatementScanner(const string &text_p) : text(text_p) {
		SkipWhitespace();
	}

	bool AtEnd() {
		SkipWhitespace();
		// A trailing semicolon is part of the statement, not something to parse.
		return position >= text.size() || (text[position] == ';' && Remaining() == ";");
	}

	//! Consumes one keyword, case-insensitively, requiring a word boundary after it.
	bool Match(const char *keyword) {
		SkipWhitespace();
		idx_t length = 0;
		while (keyword[length] != '\0') {
			length++;
		}
		if (position + length > text.size()) {
			return false;
		}
		for (idx_t i = 0; i < length; i++) {
			if (StringUtil::CharacterToUpper(text[position + i]) != StringUtil::CharacterToUpper(keyword[i])) {
				return false;
			}
		}
		if (position + length < text.size() && IsNameChar(text[position + length])) {
			return false;
		}
		position += length;
		return true;
	}

	//! All-or-nothing: leaves the position untouched unless every keyword matches.
	bool MatchSequence(const vector<const char *> &keywords) {
		auto saved = position;
		for (auto keyword : keywords) {
			if (!Match(keyword)) {
				position = saved;
				return false;
			}
		}
		return true;
	}

	//! Value of a single possibly quoted identifier, with the quoting resolved. Used for names the
	//! extension stores itself, as opposed to table references handed to QualifiedName::Parse.
	bool ReadIdentifier(string &result) {
		SkipWhitespace();
		if (position < text.size() && text[position] == '"') {
			position++;
			result.clear();
			while (position < text.size()) {
				if (text[position] == '"') {
					if (position + 1 < text.size() && text[position + 1] == '"') {
						result += '"';
						position += 2;
						continue;
					}
					position++;
					return !result.empty();
				}
				result += text[position];
				position++;
			}
			return false;
		}
		auto start = position;
		while (position < text.size() && IsNameChar(text[position])) {
			position++;
		}
		result = text.substr(start, position - start);
		return !result.empty();
	}

	//! Source text of a possibly quoted, possibly qualified table reference, kept verbatim so that
	//! QualifiedName::Parse resolves the quoting.
	bool ReadQualifiedName(string &result) {
		SkipWhitespace();
		auto start = position;
		while (true) {
			if (position < text.size() && text[position] == '"') {
				position++;
				while (position < text.size()) {
					if (text[position] == '"') {
						if (position + 1 < text.size() && text[position + 1] == '"') {
							position += 2;
							continue;
						}
						position++;
						break;
					}
					position++;
				}
			} else {
				auto name_start = position;
				while (position < text.size() && IsNameChar(text[position])) {
					position++;
				}
				if (position == name_start) {
					return false;
				}
			}
			if (position < text.size() && text[position] == '.') {
				position++;
				continue;
			}
			break;
		}
		result = text.substr(start, position - start);
		return !result.empty();
	}

	//! Inner text of a parenthesised expression, outer parentheses excluded.
	bool ReadParenthesized(string &result) {
		SkipWhitespace();
		if (position >= text.size() || text[position] != '(') {
			return false;
		}
		position++;
		auto start = position;
		idx_t depth = 1;
		while (position < text.size()) {
			auto c = text[position];
			if (c == '\'' || c == '"') {
				SkipQuoted(c);
				continue;
			}
			if (c == '(') {
				depth++;
			} else if (c == ')') {
				depth--;
				if (depth == 0) {
					break;
				}
			}
			position++;
		}
		if (depth != 0) {
			return false;
		}
		result = text.substr(start, position - start);
		StringUtil::Trim(result);
		position++;
		return !result.empty();
	}

	string Remaining() {
		SkipWhitespace();
		auto rest = text.substr(position);
		StringUtil::Trim(rest);
		return rest;
	}

private:
	void SkipWhitespace() {
		while (position < text.size()) {
			auto c = text[position];
			if (StringUtil::CharacterIsSpace(c)) {
				position++;
			} else if (c == '-' && position + 1 < text.size() && text[position + 1] == '-') {
				while (position < text.size() && text[position] != '\n') {
					position++;
				}
			} else {
				break;
			}
		}
	}

	void SkipQuoted(char quote) {
		position++;
		while (position < text.size()) {
			if (text[position] == quote) {
				if (position + 1 < text.size() && text[position + 1] == quote) {
					position += 2;
					continue;
				}
				position++;
				return;
			}
			position++;
		}
	}

	const string &text;
	idx_t position = 0;
};

//===--------------------------------------------------------------------===//
// Parse data
//===--------------------------------------------------------------------===//

struct RLSStatementParseData : public ParserExtensionParseData {
	enum class Kind : uint8_t { CREATE_POLICY, SET_ENABLED };

	Kind kind = Kind::CREATE_POLICY;
	string table;
	//! CREATE POLICY
	string policy_name;
	string using_expr;
	string check_expr;
	string command = "ALL";
	bool permissive = true;
	//! ALTER TABLE ... ROW LEVEL SECURITY
	bool enabled = false;

	unique_ptr<ParserExtensionParseData> Copy() const override {
		return make_uniq<RLSStatementParseData>(*this);
	}

	string ToString() const override {
		if (kind == Kind::SET_ENABLED) {
			return "ALTER TABLE " + table + (enabled ? " ENABLE" : " DISABLE") + " ROW LEVEL SECURITY";
		}
		string result = "CREATE POLICY " + policy_name + " ON " + table;
		result += permissive ? " AS PERMISSIVE" : " AS RESTRICTIVE";
		result += " FOR " + command;
		if (!using_expr.empty()) {
			result += " USING (" + using_expr + ")";
		}
		if (!check_expr.empty()) {
			result += " WITH CHECK (" + check_expr + ")";
		}
		return result;
	}
};

//===--------------------------------------------------------------------===//
// CREATE POLICY
//===--------------------------------------------------------------------===//

ParserExtensionParseResult ParseCreatePolicy(StatementScanner &scanner) {
	auto data = make_uniq<RLSStatementParseData>();
	data->kind = RLSStatementParseData::Kind::CREATE_POLICY;

	if (!scanner.ReadIdentifier(data->policy_name)) {
		return ParserExtensionParseResult("CREATE POLICY requires a policy name");
	}
	if (!scanner.Match("ON")) {
		return ParserExtensionParseResult("CREATE POLICY " + data->policy_name + " requires ON <table>");
	}
	if (!scanner.ReadQualifiedName(data->table)) {
		return ParserExtensionParseResult("CREATE POLICY " + data->policy_name + " requires ON <table>");
	}

	if (scanner.Match("AS")) {
		if (scanner.Match("PERMISSIVE")) {
			data->permissive = true;
		} else if (scanner.Match("RESTRICTIVE")) {
			data->permissive = false;
		} else {
			return ParserExtensionParseResult("Expected PERMISSIVE or RESTRICTIVE after AS");
		}
	}

	if (scanner.Match("FOR")) {
		string command;
		if (!scanner.ReadIdentifier(command)) {
			return ParserExtensionParseResult("Expected ALL, SELECT, INSERT, UPDATE or DELETE after FOR");
		}
		data->command = StringUtil::Upper(command);
	}

	if (scanner.Match("TO")) {
		return ParserExtensionParseResult(
		    "CREATE POLICY ... TO <role> is not supported: this extension has a single identity, taken from the "
		    "rls_user setting and readable as rls_current_user()");
	}

	if (scanner.Match("USING")) {
		if (!scanner.ReadParenthesized(data->using_expr)) {
			return ParserExtensionParseResult("USING requires a parenthesized expression");
		}
	}
	if (scanner.MatchSequence({"WITH", "CHECK"})) {
		if (!scanner.ReadParenthesized(data->check_expr)) {
			return ParserExtensionParseResult("WITH CHECK requires a parenthesized expression");
		}
	}

	if (data->using_expr.empty() && data->check_expr.empty()) {
		return ParserExtensionParseResult("CREATE POLICY requires USING or WITH CHECK");
	}
	if (data->using_expr.empty()) {
		// PostgreSQL uses the WITH CHECK expression for visibility too when USING is left out.
		data->using_expr = data->check_expr;
	}
	if (!scanner.AtEnd()) {
		return ParserExtensionParseResult("Unexpected trailing input in CREATE POLICY: " + scanner.Remaining());
	}
	return ParserExtensionParseResult(unique_ptr_cast<RLSStatementParseData, ParserExtensionParseData>(std::move(data)));
}

//===--------------------------------------------------------------------===//
// ALTER TABLE ... ROW LEVEL SECURITY
//===--------------------------------------------------------------------===//

ParserExtensionParseResult ParseAlterTable(StatementScanner &scanner) {
	auto data = make_uniq<RLSStatementParseData>();
	data->kind = RLSStatementParseData::Kind::SET_ENABLED;

	if (!scanner.ReadQualifiedName(data->table)) {
		// Some other ALTER TABLE the main parser could not handle: let its error stand.
		return ParserExtensionParseResult();
	}
	if (scanner.Match("ENABLE")) {
		data->enabled = true;
	} else if (scanner.Match("DISABLE")) {
		data->enabled = false;
	} else {
		return ParserExtensionParseResult();
	}
	if (!scanner.MatchSequence({"ROW", "LEVEL", "SECURITY"})) {
		return ParserExtensionParseResult("Expected ROW LEVEL SECURITY after ALTER TABLE " + data->table +
		                                 (data->enabled ? " ENABLE" : " DISABLE"));
	}
	if (!scanner.AtEnd()) {
		return ParserExtensionParseResult("Unexpected trailing input after ROW LEVEL SECURITY: " + scanner.Remaining());
	}
	return ParserExtensionParseResult(unique_ptr_cast<RLSStatementParseData, ParserExtensionParseData>(std::move(data)));
}

//===--------------------------------------------------------------------===//
// Entry points
//===--------------------------------------------------------------------===//

ParserExtensionParseResult RLSParseStatement(ParserExtensionInfo *, const string &query) {
	StatementScanner scanner(query);
	if (scanner.MatchSequence({"CREATE", "POLICY"})) {
		return ParseCreatePolicy(scanner);
	}
	if (scanner.MatchSequence({"ALTER", "TABLE"})) {
		return ParseAlterTable(scanner);
	}
	// Not ours: DuckDB shows its own syntax error.
	return ParserExtensionParseResult();
}

ParserExtensionPlanResult RLSPlanStatement(ParserExtensionInfo *, ClientContext &,
                                           unique_ptr<ParserExtensionParseData> parse_data) {
	auto &data = static_cast<RLSStatementParseData &>(*parse_data);

	ParserExtensionPlanResult result;
	result.requires_valid_transaction = true;
	// Policies live outside the catalog, so no database is reported as modified. That also keeps
	// these statements usable against a read-only database.
	result.return_type = StatementReturnType::NOTHING;

	if (data.kind == RLSStatementParseData::Kind::SET_ENABLED) {
		result.function = GetRLSSetEnabledStatementFunction();
		result.parameters.emplace_back(Value(data.table));
		result.parameters.emplace_back(Value::BOOLEAN(data.enabled));
		return result;
	}

	result.function = GetRLSCreatePolicyStatementFunction();
	result.parameters.emplace_back(Value(data.policy_name));
	result.parameters.emplace_back(Value(data.table));
	result.parameters.emplace_back(Value(data.using_expr));
	result.parameters.emplace_back(data.check_expr.empty() ? Value(LogicalType::VARCHAR) : Value(data.check_expr));
	result.parameters.emplace_back(Value::BOOLEAN(data.permissive));
	result.parameters.emplace_back(Value(data.command));
	return result;
}

} // namespace

RLSParserExtension::RLSParserExtension() {
	parse_function = RLSParseStatement;
	plan_function = RLSPlanStatement;
}

} // namespace duckdb
