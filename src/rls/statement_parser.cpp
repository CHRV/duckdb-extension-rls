#include "rls/statement_parser.hpp"

#include "duckdb/parser/statement/extension_statement.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "rls/policy_functions.hpp"
#include "rls/policy_store.hpp"

namespace duckdb {

//! Word characters for the text cursor below. The token scanner does not need this - the tokenizer
//! already decided where words end - but ALTER TABLE is read straight off the query string.
static bool IsNameChar(char c) {
	return StringUtil::CharacterIsAlphaNumeric(c) || c == '_' || c == '$';
}

namespace {

//===--------------------------------------------------------------------===//
// Scanner
//===--------------------------------------------------------------------===//

//! Just enough scanning to recognise the statement forms above. Expressions are not parsed here:
//! their source text is handed to the policy store, which binds them against the table.
//! Scans the token stream DuckDB's PEG parser hands an extension when its own grammar has given
//! up. Tokenizing is no longer ours to do: a token's text is the raw source slice that produced it
//! (BaseTokenizer::PushToken takes sql.substr), so quoting, string literals and casing all arrive
//! intact and the sub-lexer this class used to be has become a cursor over an array.
class StatementScanner {
public:
	explicit StatementScanner(const vector<SimpleToken> &tokens_p) : tokens(tokens_p) {
	}

	//! How many tokens were claimed, which is what the parser wants back to know where the
	//! statement ended. Terminators are left unconsumed: the peeler resumes on them itself.
	idx_t Consumed() const {
		return position;
	}

	bool AtEnd() const {
		return position >= tokens.size() || IsEnd(tokens[position]);
	}

	//! Consumes one keyword, case-insensitively. Word boundaries are the tokenizer's problem now.
	bool Match(const char *keyword) {
		if (AtEnd() || !StringUtil::CIEquals(tokens[position].text, keyword)) {
			return false;
		}
		position++;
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
		if (AtEnd() || !IsNameToken(tokens[position])) {
			return false;
		}
		result = Unquote(tokens[position].text);
		position++;
		return !result.empty();
	}

	//! Source text of a possibly quoted, possibly qualified table reference, kept verbatim so that
	//! QualifiedName::Parse resolves the quoting.
	bool ReadQualifiedName(string &result) {
		if (AtEnd() || !IsNameToken(tokens[position])) {
			return false;
		}
		result = tokens[position].text;
		position++;
		while (!AtEnd() && tokens[position].text == "." && position + 1 < tokens.size() &&
		       IsNameToken(tokens[position + 1])) {
			result += "." + tokens[position + 1].text;
			position += 2;
		}
		return !result.empty();
	}

	//! Inner text of a parenthesised expression, outer parentheses excluded. A nested unbalanced
	//! parenthesis inside a string literal cannot fool this any more - the tokenizer already
	//! decided what is a literal.
	bool ReadParenthesized(string &result) {
		if (AtEnd() || tokens[position].text != "(") {
			return false;
		}
		auto first = position + 1;
		idx_t depth = 1;
		auto cursor = first;
		while (cursor < tokens.size() && !IsEnd(tokens[cursor])) {
			auto &text = tokens[cursor].text;
			if (text == "(") {
				depth++;
			} else if (text == ")") {
				depth--;
				if (depth == 0) {
					break;
				}
			}
			cursor++;
		}
		if (depth != 0) {
			return false;
		}
		result = Render(first, cursor);
		position = cursor + 1;
		return !result.empty();
	}

	string Remaining() const {
		idx_t last = position;
		while (last < tokens.size() && !IsEnd(tokens[last])) {
			last++;
		}
		return Render(position, last);
	}

private:
	static bool IsEnd(const SimpleToken &token) {
		return token.type == TokenType::TERMINATOR || token.type == TokenType::END_OF_INPUT ||
		       token.type == TokenType::END_OF_INPUT_AUTOCOMPLETE || token.text.empty();
	}

	//! A bare word or a quoted identifier. Keywords count: PostgreSQL lets a policy be called
	//! `select` if it is quoted, and an unquoted keyword used as a name is the caller's business.
	static bool IsNameToken(const SimpleToken &token) {
		return token.type == TokenType::IDENTIFIER || token.type == TokenType::KEYWORD;
	}

	static string Unquote(const string &text) {
		if (text.size() < 2 || text.front() != '"' || text.back() != '"') {
			return text;
		}
		string result;
		for (idx_t i = 1; i + 1 < text.size(); i++) {
			result += text[i];
			if (text[i] == '"' && i + 2 < text.size() && text[i + 1] == '"') {
				i++;
			}
		}
		return result;
	}

	//! Puts the token run back together as the text a policy is stored and displayed as. The source
	//! spacing is gone by the time we see tokens, so it is reconstructed from what each token is:
	//! anything else would store `f ( x , y )` where the user wrote `f(x, y)`.
	string Render(idx_t from, idx_t to) const {
		string result;
		for (idx_t i = from; i < to; i++) {
			auto &text = tokens[i].text;
			if (!result.empty() && NeedsSpaceBefore(i)) {
				result += " ";
			}
			result += text;
		}
		return result;
	}

	//! Whether a `(` after this token is an operand rather than an argument list, which is the
	//! only thing deciding a space: `IN (1, 2)` keeps one, `coalesce(x)` does not.
	//!
	//! The token stream cannot answer this on its own. Source offsets - the one thing that would
	//! settle it exactly - are dropped by TokenIterator::RemainingTokens, and the type does not
	//! separate the two either: DuckDB classifies `coalesce` as a KEYWORD just like `IN`, because
	//! both are reserved words. So the set is spelled out. It covers the operators and predicates
	//! that take a parenthesised operand; everything else - every function, keyword-spelled or not,
	//! and every plain identifier - closes up.
	//!
	//! Getting an entry wrong costs a space in the text a policy is displayed and stored as. The
	//! expression is re-parsed from that text, so it stays correct either way.
	static bool TakesParenthesisedOperand(const SimpleToken &token) {
		if (token.type == TokenType::OPERATOR) {
			return true;
		}
		if (token.type != TokenType::KEYWORD) {
			return false;
		}
		static const char *const OPERAND_KEYWORDS[] = {"in",   "not",  "and",     "or",     "exists",   "all",
		                                               "any",  "some", "between", "values", "is",       "like",
		                                               "when", "then", "else",    "select", "returning"};
		for (auto keyword : OPERAND_KEYWORDS) {
			if (StringUtil::CIEquals(token.text, keyword)) {
				return true;
			}
		}
		return false;
	}

	bool NeedsSpaceBefore(idx_t index) const {
		auto &text = tokens[index].text;
		if (text == ")" || text == "," || text == "." || text == ";") {
			return false;
		}
		auto &previous = tokens[index - 1];
		if (previous.text == "(" || previous.text == ".") {
			return false;
		}
		if (text == "(") {
			return TakesParenthesisedOperand(previous);
		}
		return true;
	}

	const vector<SimpleToken> &tokens;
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
		    "CREATE POLICY ... TO <role> is not supported: this extension has no notion of a user or a role. A "
		    "policy that has to know who is asking reads that from wherever the application put it");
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
	return ParserExtensionParseResult(
	    unique_ptr_cast<RLSStatementParseData, ParserExtensionParseData>(std::move(data)));
}

//===--------------------------------------------------------------------===//
// ALTER TABLE ... ROW LEVEL SECURITY
//===--------------------------------------------------------------------===//

//===--------------------------------------------------------------------===//
// Entry points
//===--------------------------------------------------------------------===//

//===--------------------------------------------------------------------===//
// ALTER TABLE ... ROW LEVEL SECURITY, through the parser override
//===--------------------------------------------------------------------===//

//! DuckDB's PEG grammar parses `ALTER TABLE <name>` successfully and only then fails, on the
//! action. A parse_function extension is handed the token stream from the failure point onward, so
//! it receives `ENABLE ROW LEVEL SECURITY` with the table name already consumed and unreachable -
//! and ExtensionStatement::query is sliced from that same point. CREATE POLICY does not have the
//! problem, because the grammar gives up on the first token.
//!
//! The parser override is the one hook that still sees the whole query. It runs ahead of DuckDB's
//! parser on every statement, so the cost of declining is what matters: matching `ALTER` is a
//! whitespace skip and five character comparisons, and everything that fails it falls straight
//! through to the normal path, untouched.

//! A text cursor, not the token scanner used for CREATE POLICY: this statement carries no
//! expression to reproduce verbatim, only keywords and a table reference, so there is nothing here
//! for the tokenizer to do that a dozen lines cannot.
class TextCursor {
public:
	explicit TextCursor(const string &text_p) : text(text_p) {
		SkipSpace();
	}

	bool Match(const char *keyword) {
		SkipSpace();
		idx_t length = strlen(keyword);
		if (position + length > text.size() || !StringUtil::CIEquals(text.substr(position, length), keyword)) {
			return false;
		}
		// A keyword has to end on a boundary, or `ENABLED` would match `ENABLE`.
		if (position + length < text.size() && IsNameChar(text[position + length])) {
			return false;
		}
		position += length;
		return true;
	}

	//! Source text of a possibly quoted, possibly qualified table reference, kept verbatim so that
	//! QualifiedName::Parse resolves the quoting. Each dot-separated part is either a quoted run -
	//! which may hold spaces, dots and doubled quotes - or a bare word.
	bool ReadQualifiedName(string &result) {
		SkipSpace();
		auto start = position;
		while (true) {
			if (position < text.size() && text[position] == '"') {
				position++;
				bool closed = false;
				while (position < text.size()) {
					if (text[position] == '"') {
						if (position + 1 < text.size() && text[position + 1] == '"') {
							position += 2;
							continue;
						}
						position++;
						closed = true;
						break;
					}
					position++;
				}
				if (!closed) {
					return false;
				}
			} else {
				auto part_start = position;
				while (position < text.size() && IsNameChar(text[position])) {
					position++;
				}
				if (position == part_start) {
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

	bool AtEnd() {
		SkipSpace();
		if (position < text.size() && text[position] == ';') {
			position++;
			SkipSpace();
		}
		return position >= text.size();
	}

private:
	void SkipSpace() {
		while (position < text.size() && StringUtil::CharacterIsSpace(text[position])) {
			position++;
		}
	}

	const string &text;
	idx_t position = 0;
};

ParserOverrideResult RLSParserOverride(ParserExtensionInfo *, const string &query, ParserOptions &) {
	TextCursor cursor(query);
	if (!cursor.Match("ALTER") || !cursor.Match("TABLE")) {
		return ParserOverrideResult();
	}
	auto data = make_uniq<RLSStatementParseData>();
	data->kind = RLSStatementParseData::Kind::SET_ENABLED;
	if (!cursor.ReadQualifiedName(data->table)) {
		return ParserOverrideResult();
	}
	if (cursor.Match("ENABLE")) {
		data->enabled = true;
	} else if (cursor.Match("DISABLE")) {
		data->enabled = false;
	} else {
		return ParserOverrideResult();
	}
	// Past this point the statement is ours: DuckDB has no ALTER TABLE ... ENABLE or DISABLE of its
	// own, so nothing else could have meant this, and reporting what the spelling should have been
	// beats handing back a syntax error pointing at ENABLE.
	if (!cursor.Match("ROW") || !cursor.Match("LEVEL") || !cursor.Match("SECURITY")) {
		ParserException error("Expected ROW LEVEL SECURITY after ALTER TABLE ... %s",
		                      data->enabled ? "ENABLE" : "DISABLE");
		return ParserOverrideResult(error);
	}
	if (!cursor.AtEnd()) {
		ParserException error("Unexpected trailing input after ALTER TABLE ... %s ROW LEVEL SECURITY",
		                      data->enabled ? "ENABLE" : "DISABLE");
		return ParserOverrideResult(error);
	}

	vector<unique_ptr<SQLStatement>> statements;
	auto statement = make_uniq<ExtensionStatement>(RLSParserExtension(), std::move(data));
	statement->query = query;
	statement->stmt_location = QueryLocation(0, query.size());
	statements.push_back(std::move(statement));
	return ParserOverrideResult(std::move(statements));
}

//! Reports how much of the token stream the statement took up. A success has to say so, or the
//! parser treats the extension as having declined; an error has to say so with a negative count,
//! or it is swallowed and the next extension gets a turn.
static ParserExtensionParseResult Claim(ParserExtensionParseResult result, const StatementScanner &scanner) {
	if (result.type == ParserExtensionResultType::PARSE_SUCCESSFUL) {
		result.consumed_tokens = NumericCast<int64_t>(scanner.Consumed());
	} else if (result.type == ParserExtensionResultType::DISPLAY_EXTENSION_ERROR) {
		result.consumed_tokens = -1;
	}
	return result;
}

ParserExtensionParseResult RLSParseStatement(ParserExtensionInfo *, const vector<SimpleToken> &tokens) {
	StatementScanner scanner(tokens);
	if (scanner.MatchSequence({"CREATE", "POLICY"})) {
		return Claim(ParseCreatePolicy(scanner), scanner);
	}
	// ALTER TABLE is not reachable here - see RLSParserOverride for why - so the only statement
	// this path still claims is CREATE POLICY.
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
	parser_override = RLSParserOverride;
}

} // namespace duckdb
