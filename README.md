# Row-Level Security (RLS) Extension for DuckDB

Row-Level Security for DuckDB, modelled on PostgreSQL. Policies are stored inside the extension
and injected as filters into the query plan by an optimizer extension, so a table protected by RLS
only ever hands back the rows the current session is allowed to see.

## Building

```sh
make          # or: GEN=ninja make
```

This produces `./build/release/duckdb` with the extension pre-loaded, and the loadable binary at
`./build/release/extension/rls/rls.duckdb_extension`.

## Usage

```sql
CREATE TABLE docs (id INTEGER, owner VARCHAR, title VARCHAR);
INSERT INTO docs VALUES (1, 'alice', 'a1'), (2, 'bob', 'b1'), (3, 'alice', 'a2');

CALL enable_rls('docs');
CALL create_policy('own_rows', 'docs', 'owner = rls_current_user()');

SET rls_user = 'alice';
SELECT title FROM docs;   -- a1, a2

SET rls_user = 'bob';
SELECT title FROM docs;   -- b1
```

### Managing policies

The PostgreSQL statement syntax is supported for declaring policies and switching RLS on a table:

```sql
CREATE POLICY <name> ON <table>
    [ AS { PERMISSIVE | RESTRICTIVE } ]
    [ FOR { ALL | SELECT | INSERT | UPDATE | DELETE } ]
    [ USING ( <expression> ) ]
    [ WITH CHECK ( <expression> ) ]

ALTER TABLE <table> { ENABLE | DISABLE } ROW LEVEL SECURITY
```

`AS PERMISSIVE` and `FOR ALL` are the defaults. When only `WITH CHECK` is given, its expression is
used for visibility as well. `TO <role>` is rejected: there are no roles, only the single identity
described below. There is no `DROP POLICY` statement - DuckDB's own grammar already accepts that
spelling and rejects it later, so a parser extension never sees it; use `drop_policy()`.

The same objects are reachable through functions, which cover removal and introspection:

| Function | Purpose |
| --- | --- |
| `CALL enable_rls('tbl')` / `CALL enable_rls('schema', 'tbl')` | Switch RLS on for a table |
| `CALL disable_rls('tbl')` | Switch RLS off, keeping the policies |
| `CALL create_policy(name, tbl, using_expr [, permissive, command, with_check])` | Define a policy |
| `CALL drop_policy(name, tbl)` | Remove a policy |
| `SELECT * FROM rls_tables()` | Which tables are registered, and whether RLS is on |
| `SELECT * FROM rls_policies()` | Every policy, with its expression and options |
| `SELECT rls_current_user()` | The current identity, i.e. the `rls_user` setting |

Each statement of the syntax above has to be sent as its own query. DuckDB only hands a statement
to a parser extension after its own grammar has failed on the whole query string, and the helper it
uses to split a multi-statement string at that point mis-slices it, so
`CREATE POLICY ...; SELECT ...` in a single call fails with a spurious syntax error. Every client
driver sends one statement per call; it is `duckdb -c "a; b"` and hand-assembled multi-statement
strings that are affected.

Table references accept `tbl`, `schema.tbl` and `db.schema.tbl`; they are resolved through the
catalog, so a table that does not exist is an error rather than a silent registration. Policies are
scoped to one table in one database - a same-named table in another attached database is unaffected.

Named parameters of `create_policy`:

- `permissive` (default `true`) - permissive policies are OR-ed together; restrictive ones
  (`permissive=false`) are AND-ed on top, exactly as in PostgreSQL.
- `command` (default `'ALL'`) - one of `ALL`, `SELECT`, `INSERT`, `UPDATE`, `DELETE`. A policy only
  applies to the command it names.
- `with_check` - the expression new rows must satisfy on INSERT and UPDATE. When omitted, the
  `using_expr` is used, so a policy cannot write a row it would then hide.

### Identity

**This extension does not authenticate.** It enforces policies against an identity someone else
established. There are two ways that identity reaches it, and they differ in exactly one respect:
whether a client that can only send SQL is able to choose it.

**Bound from the embedder**, through a C++ entry point with no SQL spelling:

```cpp
#include "rls/identity.hpp"

void MyExtension::OnConnectionOpened(ClientContext &context) {
    RLSBindIdentity(context, subject);   // whoever calls this has already decided
}
```

The identity lives in the connection's `registered_state`, which no query can reach - it cannot be
read back, changed, or cleared from SQL, and `SET rls_user` on such a connection is refused rather
than silently ignored. `RLSClearIdentity` releases it, so a pooled connection does not carry one
session's identity into the next. Nothing here verifies anything: the extension holds no
credentials, no tokens and no verification logic, and an extension that does authentication can be
written against this seam without this one learning what a credential is.

**From the `rls_user` setting**, consulted only when nothing was bound:

```sql
SET rls_user = 'alice';
```

A bare `SET` is session-scoped, so connections do not see each other's identity. `SET GLOBAL
rls_user = ...` would apply to every connection - use it only for a single-user process. The host
application can also set it at connection time through the usual DuckDB config mechanism.

Either way, with no identity configured `rls_current_user()` is `NULL`, so a policy comparing
against it matches nothing.

The boundary the binding draws is between **code running in the process** and **SQL arriving over
the wire**, not between privileged and unprivileged callers: any extension loaded into the same
process can call `RLSBindIdentity`. For an embedded database that is the boundary that matters, but
it is the one being claimed, and no more.

## Semantics

The predicate applied to a scan is

```
(permissive_1 OR permissive_2 OR ...) AND restrictive_1 AND restrictive_2 AND ...
```

restricted to the policies whose `command` matches the statement. The same combination is applied
to `WITH CHECK` when a row is written: an `INSERT` or `UPDATE` producing a row that does not satisfy
it fails with `new row violates row-level security policy for table "..."`, and nothing is written.

It is **deny by default**:

- RLS enabled with no applicable policy denies every row.
- A policy expression that cannot be parsed or bound is rejected when it is created, and fails the
  query if it stops binding later (say because a column was dropped). It never degrades into an
  unfiltered scan.
- No identity configured means no rows for an identity-based policy.
- RLS enabled with no policy covering `INSERT` rejects every insert.

Policies live in the `DatabaseInstance` object cache, not in SQL tables, so no query can read or
rewrite them - the management functions are the only way in. Changes follow the surrounding
transaction: a transaction sees its own policy changes immediately, `COMMIT` publishes them and
`ROLLBACK` discards them.

## What is covered

`make test` runs the suite in `test/sql`:

| File | Covers |
| --- | --- |
| `basic.test` | Loading, a simple policy, enable/disable round trip |
| `deny_by_default.test` | Every fail-closed path |
| `policy_management.test` | Lifecycle, introspection, error handling |
| `policy_combination.test` | Permissive OR, restrictive AND, per-command policies |
| `session_user.test` | `rls_user` driven policies, including prepared statements |
| `transactions.test` | COMMIT / ROLLBACK of policy changes |
| `isolation.test` | Per-database and per-schema scoping, tamper resistance |
| `queries.test` | Projections, aggregates, joins, subqueries, views, CTEs, CTAS, index scans |
| `dml.test` | UPDATE / DELETE row visibility |
| `syntax.test` | CREATE POLICY / ALTER TABLE statement forms |
| `write_check.test` | WITH CHECK on INSERT and UPDATE |
| `expressions.test` | What a policy expression may contain |
| `subqueries.test` | Subqueries in USING, including correlated and nested RLS |
| `enforcement.test` | RETURNING, ON CONFLICT, per-scan commands, optimizer settings, PREPARE |
| `identity.test` | The identity fallback, and that SQL has no way to bind or read an identity |

The filter is keyed off the bound catalog entry rather than the scan function name, so index scans
and scans into attached databases are covered as well.

## How enforcement holds

Which policies apply to a scan is decided by what the statement does to *that* table, not by what
the statement is: the target of an `UPDATE` or `DELETE` is governed by the policies for that
command, and every table the statement merely reads - including a second reference to the target
inside a subquery - by its `SELECT` policies, as in PostgreSQL. A `RETURNING` clause leaves a
projection above the write and changes none of this.

A `WITH CHECK` is evaluated against the row as it will be, including the columns the statement
leaves alone. Those are not carried in an update's plan, so the rest of the row is projected into
it - the same rewrite the binder performs for `RETURNING` - which makes the update go through
delete + insert instead of being applied in place. Only an `UPDATE` whose checks read a column it
does not assign pays for that. When no policy declares an explicit `WITH CHECK` the question does
not arise at all: the rows reaching the write already passed the read filter built from the same
policies, so if the statement assigns none of the columns those policies read, the new row is
allowed for the same reason the old one was and nothing is evaluated.

Three shapes cannot be enforced and are refused rather than allowed through:

- `INSERT ... ON CONFLICT DO UPDATE`, and the `INSERT OR REPLACE` that is built on it. The
  conflicting row is modified inside the insert operator, against the table directly: no scan for
  the filter to sit on, and a tuple the check was not built for. `DO NOTHING` is fine - it writes
  nothing, and the rows it does insert are checked.
- A column whose new value comes from a **volatile** `DEFAULT` that a policy reads. The check and
  the write would each evaluate it, so the row that gets stored is not the row that was checked.
- A policy over a **generated column**, refused when the policy is declared. Such a column is
  computed above the scan and stored nowhere, so neither the filter nor the check can reach it.

Because policies are applied while the query is optimized, a session that disabled the optimizer
would read every protected table unfiltered. `PRAGMA disable_optimizer` and
`SET disabled_optimizers = 'extension'` are therefore refused while any table is protected: the
setting is put back and the query fails. Disable RLS on the tables involved if a query really has
to run unoptimized. Any other optimizer can be disabled freely.

## What a policy expression may contain

Any scalar expression over the table's own columns: arithmetic, boolean logic, `BETWEEN`, `IN`
lists, `CASE`, `CAST`, string and regex functions, list functions and lambdas, plus session state
through `rls_current_user()` and `getvariable()`.

A `USING` expression may also contain a **subquery**, correlated or not, which is what makes the
usual PostgreSQL membership pattern work:

```sql
CREATE POLICY member_can_read ON docs USING (
    EXISTS (SELECT 1 FROM membership m
            WHERE m.doc = docs.id AND m.member = rls_current_user()));
```

Those are applied differently from plain expressions. A subquery is turned into a join by DuckDB's
binder, which has finished long before an optimizer extension runs, so an injected expression could
never be flattened. Instead the scan is replaced with the plan the binder itself produces for
`SELECT <the scan's columns> FROM <table> WHERE <the policy>`, wrapped in a projection that
republishes the scan's original table index. The policy is bound in isolation from the calling
query - it cannot reach the caller's tables, the same way a view body cannot.

Two consequences worth knowing:

- A policy reading **another** protected table sees that table's own policies.
- A policy reading **its own** table does not: that scan is left unfiltered, because re-applying the
  policy to the scan the policy introduced would not terminate.

`WITH CHECK` may hold a subquery too, and so may the `USING` expression a policy without one falls
back to. Writes take the same route by a different door: the predicate goes back to the binder as
`SELECT (<the check>) FROM <table>`, and the scan of the table in the resulting plan is replaced by
the row being written - a projection whose columns are that row's new values. The check therefore
reads the new row wherever it would have read the table, while the subquery keeps the shape the
binder gave it. The write's own input rides through the same projection so the joins the subquery
introduced cannot lose it.

So the usual membership pattern governs writes as well: a row may be inserted only if the
membership table admits it, and an `UPDATE` moving a row out of what it admits is refused. As on a
read, a subquery reading another protected table sees that table's own policies.

Aggregates, window functions, prepared parameters, and references to another table outside a
subquery are refused when the policy is declared - as they are in PostgreSQL.

## Known gaps

- **No roles.** There is a single identity (`rls_user`), no `TO role` clause and no role hierarchy.
- **No `DROP POLICY` statement**, for the reason given above. `drop_policy()` does the same thing.
- **Policies are not persisted.** They live in memory for the lifetime of the database instance and
  have to be re-declared when it is reopened.
- **Nothing here authenticates.** RLS is enforcement of a decision the embedding application has
  already made. On a connection with no bound identity, any session can `SET rls_user` to any
  value; binding one through `RLSBindIdentity` is what closes that, and it is the embedder's job to
  decide what the identity is.
- **The binding path has no SQL test coverage**, by construction - a spelling `identity.test` could
  reach would be a way for a query to forge an identity. `identity.test` covers the fallback and
  the absence of a SQL surface; the binding itself needs a C++ test, which the build currently
  disables (`ENABLE_UNITTEST_CPP_TESTS=FALSE` in the CI-tools makefile).
- **Dropping a table does not drop its policies.** A table recreated under the same name comes back
  protected; release the name with `drop_policy`. This errs towards denying rows.
- **A prepared statement is re-planned on every execution while any table is protected.** Policy
  changes are invisible to the catalog version DuckDB watches to decide on a rebind, and a
  statement prepared before a policy existed holds a plan with no filter in it. Asking for the
  rebind is what closes that, at the cost of the plan caching `PREPARE` would otherwise buy.

## Running the tests

```sh
make test
```
