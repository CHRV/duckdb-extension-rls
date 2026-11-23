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
CALL create_policy('own_rows', 'docs', 'owner = getvariable(''app_user'')');

SET VARIABLE app_user = 'alice';
SELECT title FROM docs;   -- a1, a2

SET VARIABLE app_user = 'bob';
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
used for visibility as well. `TO <role>` is rejected: this extension has no notion of a user or a
role at all. There is no `DROP POLICY` statement - DuckDB's own grammar already accepts that
spelling and rejects it later, so a parser extension never sees it; use `drop_policy()`.

The same objects are reachable through functions, which cover removal and introspection:

| Function | Purpose |
| --- | --- |
| `CALL enable_rls('tbl')` / `CALL enable_rls('schema', 'tbl')` | Switch RLS on for a table |
| `CALL disable_rls('tbl')` | Switch RLS off, keeping the policies |
| `CALL create_policy(name, tbl, using_expr [, permissive, command, with_check])` | Define a policy |
| `CALL drop_policy(name, tbl)` | Remove a policy |
| `SELECT * FROM rls_tables()` | Which tables are registered, whether RLS is on, and whether their policies are written down |
| `SELECT * FROM rls_policies()` | Every policy, with its expression and options |

Policy changes are serialised, one at a time, per database. The first change a transaction makes -
through any of the functions above or either statement form - takes a lock that is held until that
transaction commits or rolls back; a second transaction that tries to change a policy while the
first one holds it is refused outright rather than made to wait. The reason is a check that only
one of them can pass, not a deadlock: two transactions each validate a `create_policy` against
their own snapshot, both can find no conflict and both be told they succeeded, and only one of them
actually ends up in the committed catalog - whichever direction that happens to be. PostgreSQL
closes the same window with a lock on the table being altered; a plain transaction that never
touches a policy is unaffected and never takes this one.

The two statements reach the extension by different routes, which is visible in one place only.
`CREATE POLICY` arrives through the ordinary parser extension: DuckDB's own grammar fails on it,
hands the remaining tokens over, and the extension reports how many it consumed - so it composes
with other statements in one string. `ALTER TABLE ... ROW LEVEL SECURITY` cannot go that way,
because DuckDB's grammar accepts `ALTER TABLE` and fails partway through, leaving nothing usable to
hand over. It arrives instead through a *parser override*, which is offered the whole query string
before parsing begins and either claims all of it or declines. So that statement has to be sent as
its own query; `ALTER TABLE docs ENABLE ROW LEVEL SECURITY; SELECT 1` is a syntax error. Every
client driver sends one statement per call, so this affects `duckdb -c "a; b"` and hand-assembled
multi-statement strings.

Parser overrides are off unless a database opts in, so loading the extension sets
`allow_parser_override_extension = STRICT` globally. The override declines every query that is not
this one statement, which leaves it to be parsed normally; `STRICT` rather than `FALLBACK` because
only `STRICT` surfaces the error the override reports for a statement it has claimed and found
malformed - `ALTER TABLE docs ENABLE ROW SECURITY` says what the spelling should have been instead
of pointing at `ENABLE`.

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

### What the extension does not do

**This extension has no notion of a user, a role or a grant, and authenticates nothing.** It
enforces policies, and it can be told to stop. That is all of it.

A policy that has to know who is asking reads that from wherever the embedding application put it.
DuckDB's own session variables are enough for most hosts and cost this extension nothing:

```sql
SET VARIABLE app_user = 'alice';
CALL create_policy('own_rows', 'docs', 'owner = getvariable(''app_user'')');
```

An application that wants something SQL cannot forge registers a scalar function of its own, from
its own extension, and policies call that instead. Either way the value is not this extension's
business: it binds the expression, evaluates it per row, and does not look at what is in it. With
nothing configured the comparison yields `NULL`, which hides every row rather than showing them.

### Bypassing

Enforcement asks exactly one question about authority: *may this connection read and write every
protected table with no filter and no `WITH CHECK`* - what a backup, a restore or a migration
needs. It is all-or-nothing rather than per-table: a per-table bypass is already expressible as a
policy, and making it a capability would be the first half of a grant system.

That is the whole of the authority surface. Everything else the extension does - which filter goes
on which scan, how permissive and restrictive policies combine, what a `WITH CHECK` is evaluated
against - is mechanism, and is not configurable: it is the thing being guaranteed.

One table sits outside that authority no matter what: `__rls.policy_log`, where the policies
themselves live. Reading and writing every protected table unfiltered is not the same authority as
reaching the place the policies are kept, so a bypassing connection reads no row of the log and
writes none, exactly like anyone else - see *The log is protected by the extension it belongs to*
below.

#### The default answer: a setting

False unless asked for.

```sql
SET rls_bypass = true;          -- this connection
SET GLOBAL rls_bypass = true;   -- every connection that has not set its own
```

A bypassing connection also runs fine with the optimizer off, as far as the tables it protects go,
since enforcement was not going to apply to them anyway. That stops being true the moment the
database keeps a policy log: the log is protected by that same optimizer pass for every connection,
bypassing or not, so turning the optimizer off is refused regardless of bypass on a database that
has one.

This is a plain DuckDB setting, so **anything that can send arbitrary SQL can turn enforcement off
for itself**, and can equally drop the policies with `drop_policy()` or `ALTER TABLE ... DISABLE
ROW LEVEL SECURITY`. It holds against a client that sends queries the application composed; it does
not hold against a client handed a raw SQL console. For an embedded database, where raw SQL does
not usually reach the user, that is the whole of what is needed.

#### Answering it yourself

An application that needs a boundary SQL cannot cross replaces the answer, from C++:

```cpp
#include "rls/bypass.hpp"

static bool ServiceAccountsBypass(ClientContext &context) {
    auto state = context.registered_state->Get<MyAuthState>(MyAuthState::REGISTERED_NAME);
    return state && state->is_service_account;     // state SQL can neither write nor see
}

void MyExtension::Load(ExtensionLoader &loader) {
    RLSSetBypassCheck(loader.GetDatabaseInstance(), ServiceAccountsBypass);
}
```

Note the shape: an extension doing authorisation **calls** this, it does not implement an interface
this extension registers. There is nothing to register, no ordering between plugins, and no
callback running inside a half-optimized plan. `RLSSetBypassCheck` has no SQL spelling, so a client
that can only send queries can neither install a check nor remove one.

An installed check **replaces** the setting rather than adding to it. Every spelling of
`SET rls_bypass` is refused from then on - on, off and `RESET` alike - rather than silently
ignored: a session that believes it switched enforcement off and did not is worse off than one that
cannot ask at all, and leaving any of them working would say the setting still means something
here. Installing a check clears the setting first, so it reads `false` from then on rather than
whatever it was holding. A check that wants the setting to still count calls `RLSBypassFromSetting`
itself; `nullptr` puts the default back.

Install it while the database is being set up, before connections start serving queries: the
pointer is read on every query, and swapping it under a running one gives that query whichever
answer it happened to read.

A connection that had already run `SET rls_bypass = true` for itself before a check was installed
is not stuck holding it. Installing a check - and removing or replacing one - clears any
`rls_bypass` value a connection had set for itself, on that connection's next statement. The
install itself only reaches the database-wide value directly, since it cannot safely reach into
another connection's settings; each connection notices on its own, the next time it asks, that the
check has changed since it last did, and clears its own leftover value at that point. This is what
lets a check that reads the setting (`RLSBypassFromSetting` itself, or one that calls it alongside
its own logic) trust what it reads: without it, a value set while a different check - the default
included - was in force could go on meaning something nobody intended once a new check started
reading it.

One thing this does not change: whoever is in the process is trusted. Any extension loaded
alongside can call `RLSSetBypassCheck`, just as it could reach the policy store directly. The
boundary being claimed is **code running in the process** against **SQL arriving over the wire**,
and no more than that.

## Semantics

The predicate applied to a scan is

```
(permissive_1 OR permissive_2 OR ...) AND restrictive_1 AND restrictive_2 AND ...
```

restricted to the policies whose `command` matches the statement. An `UPDATE` or `DELETE` reads the
rows it is about to change, so its target scan is governed by the `SELECT` policies as well as by
the policies for the command itself - a row the `SELECT` policies hide cannot be updated, deleted
or handed back through `RETURNING`. Each command's policies are combined on their own and the
results AND-ed, so a permissive `UPDATE` policy cannot widen what `SELECT` allows. The same
combination is applied to `WITH CHECK` when a row is written: an `INSERT` or `UPDATE` producing a row that does not satisfy
it fails with `new row violates row-level security policy for table "..."`, and nothing is written.

It is **deny by default**:

- RLS enabled with no applicable policy denies every row.
- A policy expression that cannot be parsed or bound is rejected when it is created, and fails the
  query if it stops binding later (say because a column was dropped). It never degrades into an
  unfiltered scan.
- Session state a policy reads but nothing set is `NULL`, so the comparison matches no row.
- RLS enabled with no policy covering `INSERT` rejects every insert.

The policies a query is filtered by live in the `DatabaseInstance` object cache, so no query can
read or rewrite them - the management functions are the only way in. That cache evicts by
least-recent use once entries report a memory size, and an evicted policy store is a table that
silently stops being protected, so the store reports no size at all and is never a candidate.
Changes follow the surrounding transaction: a transaction sees its own policy changes immediately,
`COMMIT` publishes them and `ROLLBACK` discards them.

## Persistence

Policies survive closing the database. Each protected database keeps its own, in a table inside
itself:

```sql
CALL create_policy('own_rows', 'docs', 'owner = getvariable(''app_user'')');
-- close, reopen
SELECT title FROM docs;   -- still filtered, on the first statement
```

What is written down is the **operation**, not the resulting state: one appended row per
`enable_rls`, `disable_rls`, `create_policy` or `drop_policy`, replayed in order when the database
is next opened. `RLSOperation` is already the type every management function funnels through, so
replaying the log is replaying the calls - and a table this extension only ever appends to is one no
half-finished write can leave inconsistent.

The write happens where the call does, inside the caller's transaction, so the file and the
in-memory store commit and roll back as one. There is no second commit protocol and no window where
one has a policy the other does not. It also means **declaring a policy is a write**, which brings
DuckDB's rule that one transaction writes to one attached database: a transaction that has already
written to another database cannot also declare a policy here.

The replay happens at the start of a query, before anything is planned and before enforcement asks
whether any table is protected - so a reopened database is filtered from its first statement, not
its second. It runs once per attached database, and reads through the storage layer rather than by
running a query of its own. A database attached later is replayed by the next query after it is
attached.

Policies belong to the file, not to the name it is attached under: the log records the schema and
table, and the database name comes from wherever the file is attached this time.

```sql
ATTACH 'docs.db' AS anything_you_like;
SELECT * FROM anything_you_like.main.docs;   -- filtered by the policies in docs.db
```

The alias is how a query reaches the database, not what identifies it, and the extension tracks
that distinction rather than the alias alone. Re-using an alias for a different database - detach
it, attach something else in its place - drops what was recorded under that alias, because it now
names a different file with policies of its own or none at all:

```sql
ATTACH 'docs.db' AS db;
CALL enable_rls('db.main.t');
DETACH db;
ATTACH 'other.db' AS db;      -- a different file, its own table t, never protected
SELECT * FROM db.main.t;      -- unfiltered: this is other.db, not docs.db
```

Renaming one with `ALTER DATABASE ... SET ALIAS TO`, by contrast, carries its policies across: it is
still the same file, so what was recorded under the old name is re-keyed to the new one rather than
dropped.

```sql
ALTER DATABASE anything_you_like SET ALIAS TO something_else;
SELECT * FROM something_else.main.docs;   -- still filtered by the policies in docs.db
```

Two databases have nothing to write to, and say so rather than leaving it to be discovered at the
next open - `rls_tables()` reports `persisted`:

- An **in-memory** database. Its policies last exactly as long as it does, which is all of its life.
- One attached **read-only**. Its log is still replayed, so policies already in the file are in
  force; a policy declared on it holds for the session and is gone when it closes.

### The log is protected by the extension it belongs to

The log is `__rls.policy_log`, an ordinary table - which is what lets DuckDB checkpoint it and read
it back, and also what would let SQL reach it. Enforcement reports it as RLS-enabled with no policy
at all, which is deny by default: a query reads no row of it and writes none. That includes a
connection that may bypass. Bypass answers "may this connection read and write every *protected*
table with no filter and no `WITH CHECK`", and the log is not one of the tables policies protect -
it is where the policies are kept - so a bypassing connection reads no row of it and writes none,
exactly like anyone else. The extension's own reads and appends go through the storage layer and
never meet enforcement, which is what lets it maintain the log in the first place.

Deny-by-default already covers every row of the log, for every connection. It does not cover the
catalog, so these statements are refused outright, also including a connection that may bypass -
reading and writing protected tables unfiltered, the log's own rows included, is not the same
authority as removing the place the policies are kept:

| Refused | Because |
| --- | --- |
| `CREATE` anything in `__rls` | A table this build cannot read where the log goes refuses every table of that database from the next open, and no SQL would undo it; anything else under the log's name stops policies on that database being written down |
| `DROP TABLE __rls.policy_log` | Leaves every table in the database unprotected at the next open |
| `DROP SCHEMA __rls` | The same, by another name |
| `ALTER` anything in `__rls` | Renaming the log, or taking a column off it, does what dropping it does |

What they have in common is that the running instance would carry on filtering exactly as before -
the policies are in memory - so nothing would look wrong until the database was reopened.
`drop_policy()` and `ALTER TABLE ... DISABLE ROW LEVEL SECURITY` say it out loud and are left alone;
these do not. This is not an authority boundary and does not pretend to be one: anything that can
send arbitrary SQL can still drop every policy by name. It is the difference between stopping
enforcement and stopping it silently.

These guards run in the optimizer, and the optimizer can be switched off on an instance that has
nothing to protect yet, so reading the log does not rely on them. A view or anything else that is
not a table under the log's name reads as no log at all - no log table can have been there beside
it - and declaring a policy on that database is refused until it is dropped. A log table this build
cannot read is refused rather than ignored, but only for the tables of that database, a bypassing
connection's included: every other query keeps running, and `DETACH` is the way out.

## What is covered

`make test` runs the suite in `test/sql`:

| File | Covers |
| --- | --- |
| `basic.test` | Loading, a simple policy, enable/disable round trip |
| `deny_by_default.test` | Every fail-closed path |
| `policy_management.test` | Lifecycle, introspection, error handling |
| `policy_combination.test` | Permissive OR, restrictive AND, per-command policies |
| `policy_context.test` | Policies reading session state the application supplies, including prepared statements |
| `transactions.test` | COMMIT / ROLLBACK of policy changes |
| `isolation.test` | Per-database and per-schema scoping, tamper resistance |
| `queries.test` | Projections, aggregates, joins, subqueries, views, CTEs, CTAS, index scans |
| `dml.test` | UPDATE / DELETE row visibility |
| `syntax.test` | CREATE POLICY / ALTER TABLE statement forms |
| `write_check.test` | WITH CHECK on INSERT and UPDATE |
| `expressions.test` | What a policy expression may contain |
| `subqueries.test` | Subqueries in USING and in WITH CHECK, including correlated and nested RLS |
| `enforcement.test` | RETURNING, MERGE INTO / ON CONFLICT, per-scan commands, optimizer settings, PREPARE |
| `bypass.test` | `rls_bypass` at session and global scope, and what it does and does not switch off |
| `write_visibility.test` | A row the `SELECT` policies hide cannot be updated, deleted or returned |
| `persistence.test` | Policies across a reopening, and what may not be done to the log |
| `persistence_attach.test` | Which databases carry their policies, and which only hold them for the session |
| `attach_identity.test` | An alias reused for a different database, and a database renamed with `ALTER DATABASE ... SET ALIAS TO` |
| `attach_rename_pending.test` | Policy changes not yet committed when their database is renamed, from the same connection or another |
| `policy_log_damage.test` | A view or an unreadable table where the log goes, kept inside that database |
| `triggers.test` | Trigger bodies reading or writing protected tables, and the pre-update image an `OLD TABLE` trigger reads |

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

A column the statement leaves out is not a problem: DuckDB evaluates a `DEFAULT` in the plan that
feeds the write rather than in the write itself, so the check reads the same computed value the row
will hold - a volatile one, `nextval()` included, among them.

Two shapes cannot be enforced and are refused rather than allowed through:

- **`MERGE INTO`, and both forms of `INSERT ... ON CONFLICT`,** which DuckDB plans as one. A merge
  decides per source row whether to insert, update or delete and carries all three out inside one
  operator against the table directly: no scan for the filter to sit on, and no single new-row
  layout to check. `INSERT OR REPLACE` stays an insert operator carrying a conflict action of its
  own and is refused on the same grounds. Only the merge's own target counts - a merge into a table
  with no policies is an ordinary statement, and the tables it reads are filtered like any other.
- A policy over a **generated column**, refused when the policy is declared. Such a column is
  computed above the scan and stored nowhere, so neither the filter nor the check can reach it.

Because policies are applied while the query is optimized, a session that disabled the optimizer
would read every protected table unfiltered. `PRAGMA disable_optimizer` and
`SET disabled_optimizers = 'extension'` are therefore refused while any table is protected: the
setting is put back and the query fails. Disable RLS on the tables involved if a query really has
to run unoptimized. Any other optimizer can be disabled freely. A connection that may bypass is
exempt - it was not going to be enforced against anyway - and can run unoptimized.

Checking that at the start of a query is not enough on its own, and not for one reason only.
`enable_optimizer` is per connection, but `disabled_optimizers` lives on `DBConfig` and is shared by
every connection, so another session can switch extension optimizers off in the window between the
check and this statement being optimized - and that session needs no privilege at all, since the
setting is plain DuckDB. Separately, whether anything is protected at all is answered at query start
too, and another connection can commit `enable_rls` and a policy of its own in that same window. The
check at query start is therefore backed by a second one in `OnFinalizePrepare`, which runs once the
plan exists, asks both questions again rather than trusting what query start decided, and refuses the
query if the enforcement pass was never reached. A precondition has a window; an invariant verified
after the fact does not. `make test_race` holds the optimizer setting down from one connection while
another reads a protected table, and fails on any query that comes back unfiltered.

None of the above runs at all unless `RLSTransactionState` is registered on the connection asking -
`QueryBegin` and `OnFinalizePrepare` are methods on it, and a `ClientContextState` only has its hooks
called once something has registered it. The extension registers it from an `OnConnectionOpened`
callback, and that callback only reaches a connection opened after the callback itself is registered.
A client has to already hold an open connection in order to run `LOAD rls` in the first place, so
that connection - and any other the embedding application already had open at load time - would
otherwise never receive it, and would run its next statement against an empty in-memory store no
matter what the policy log on disk says. Loading the extension therefore also walks every connection
already open and registers the state on each directly. Belt and braces alongside that, the
enforcement pass calls `QueryBegin` on its own transaction state itself if nothing else already has,
which is what would catch a future DuckDB that changes the order connections and callbacks arrive in.
`make test_first_query` reproduces the gap this closes: it reopens a database that already has a
policy on disk, removes the registered state to stand in for a connection that never received it, and
checks that the very next query is filtered anyway.

## What a policy expression may contain

Any scalar expression over the table's own columns: arithmetic, boolean logic, `BETWEEN`, `IN`
lists, `CASE`, `CAST`, string and regex functions, list functions and lambdas, plus whatever the
application uses to carry session state - `getvariable()`, or a function of its own.

A `USING` expression may also contain a **subquery**, correlated or not, which is what makes the
usual PostgreSQL membership pattern work:

```sql
CREATE POLICY member_can_read ON docs USING (
    EXISTS (SELECT 1 FROM membership m
            WHERE m.doc = docs.id AND m.member = getvariable('app_user')));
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

- **A `DETACH` with no matching `ATTACH` afterwards leaves that alias's entries in place.** The
  store only reconciles an alias against what it currently names, which happens when a query
  reaches it - a `DETACH` with nothing attached in its place is never reached again, so its table
  and policies stay recorded under an alias no query can resolve any more. Nothing is mis-filtered
  by this: no table is reachable under that alias to filter wrongly. The only visible effect is that
  `rls_tables()` goes on listing it, and `HasEnabledTable()` goes on counting it, which can make a
  query that touches no protected table at all still be refused for running with the optimizer
  disabled. That is the fail-closed direction, so it is left alone rather than given a `DETACH` hook.
- **No users and no roles.** No `TO role` clause, no role hierarchy, and nothing that identifies a
  connection. `rls_bypass` is the nearest thing to PostgreSQL's `BYPASSRLS`, and there is no
  equivalent of `FORCE ROW LEVEL SECURITY` - both of those rest on object ownership, which DuckDB
  does not have.
- **Nothing here authenticates.** RLS is enforcement of a decision the embedding application has
  already made; see *What the extension does not do* for where that decision lives.
- **No `ALTER POLICY`, and no `DROP POLICY` statement.** `drop_policy()` and a re-`create_policy()`
  do the same things.
- **The operation log only grows.** Every policy change appends a row and nothing compacts them, so
  a database that toggles RLS per query grows a log in proportion. Declaring policies once at
  startup, which is the usual shape, writes a handful of rows for the life of the file.
- **A damaged log fails every query** against its database rather than being ignored, since a log
  that cannot be read is indistinguishable from one that would have protected something. The
  statements that could produce one are refused, so this is about a corrupted file rather than
  about SQL.
- **Policies are not catalog objects.** In PostgreSQL a policy is one, with the dependency tracking
  and `pg_dump` support that brings. Here it is a row in a table the extension maintains, which
  survives reopening the database but is not something the catalog knows about.
- **Dropping a table does not drop its policies**, and now that they are written down, a table
  recreated under the same name comes back protected across reopenings too. Release the name with
  `drop_policy`. This errs towards denying rows.
- **`TRUNCATE` behaves as a filtered `DELETE`**, removing only the rows the policies admit. PostgreSQL does not subject `TRUNCATE` to row security at all - it requires the table
  owner's privilege and empties the table. The difference is in the restrictive direction, but it
  is a difference.
- **`SELECT` policies are applied to an `UPDATE` or `DELETE` target unconditionally**, where
  PostgreSQL adds them only when the statement has a `WHERE` clause or a `RETURNING` list. That
  distinction is not legible from the plan an optimizer extension is handed. So an
  `UPDATE t SET c = 1` with no `WHERE` reaches only the rows the `SELECT` policies admit. Again
  restrictive rather than permissive.
- **A prepared statement is re-planned on every execution while any table is protected.** Policy
  changes are invisible to the catalog version DuckDB watches to decide on a rebind, and a
  statement prepared before a policy existed holds a plan with no filter in it. Asking for the
  rebind is what closes that, at the cost of the plan caching `PREPARE` would otherwise buy. A
  connection that may bypass pays neither the rebind nor the enforcement for the tables it
  protects. That is narrower than it sounds: on a database that keeps a policy log, no connection
  may run with the optimizer switched off, bypassing or not, because the log is protected by that
  same pass regardless of what is or is not enabled on any table.
- **A data-modifying operator this build does not know is refused, not enforced.** DuckDB reserves
  `LogicalOperatorType` `[100, 124]` for data modification and this build handles `INSERT`,
  `DELETE`, `UPDATE` and `MERGE INTO`. Anything else landing there in a later DuckDB writes rows
  through a path with no `WITH CHECK` behind it, so the query fails rather than running unchecked.
  Nothing in this build reaches that branch; it is a tripwire for the version that adds one, and
  `MERGE INTO` is what it caught when it arrived.

## Running the tests

```sh
make test        # the sqllogictest suite
make test_cpp    # the C++ tests: test_bypass, test_race, test_first_query, test_policy_race, test_log_planting
```

The five C++ tests build against the release library and run as standalone programs, rather than
as cases in the unittest binary, because the extension CI-tools build passes
`ENABLE_UNITTEST_CPP_TESTS=FALSE`.

`test_bypass` exists because `RLSSetBypassCheck` has no SQL spelling - that is the point of it - so
sqllogictest cannot reach the seam. It installs the check an application doing its own
authorisation would write, one reading per-connection state SQL can neither write nor see, and
covers that it replaces the setting rather than adding to it, that `SET rls_bypass` is refused
while it is installed, and that `nullptr` puts the default back.

`test_race` needs two connections running at once, which sqllogictest also cannot express. It holds
`disabled_optimizers` down from one connection while another reads a protected table, and fails if
any query comes back unfiltered. Both refusals and correctly filtered results are passes; the run
reports as inconclusive if the attacker never won the race, so a green result cannot come from the
test failing to exercise anything.

`test_first_query` exists because the seam it reaches has no SQL spelling either: whether
`RLSTransactionState` is registered on the connection at all. It reopens a database with a policy
already on disk, then removes the registered state - what an already-open connection looks like at
the moment the extension is loaded into it, before this build's fix walks the connection list - and
checks that the very next query is filtered anyway rather than reading the table unprotected.

`test_policy_race` needs two transactions open at once, which is the third thing sqllogictest
cannot express. It has one connection declare a policy inside a transaction and another try to
declare one of the same name before the first commits, and covers that the second is refused
rather than quietly overwriting the first at commit time, that retrying after the commit gets the
honest "already exists" error, that a `ROLLBACK` frees the next caller as readily as a `COMMIT`,
and that a transaction changing no policy never takes the flag at all.

`test_log_planting` writes into a policy log from a DuckDB opened without the extension
(`load_extensions = false`), standing in for another build or plain DuckDB: the extension refuses
those writes itself. It covers that a row this build does not understand still counts when the next
sequence number is handed out, so a policy declared afterwards is not numbered before it.
