# CodeQL4Perl

**CodeQL-style static analysis for Perl.**

GitHub's CodeQL has no Perl support. CodeQL4Perl implements the same pipeline
for Perl code:

```
Perl source --> extractor --> relational database --> taint analysis --> queries --> SARIF
                  (PPI)          (SQLite facts)         (dataflow)        (QL)      (or text/CSV/JSON)
```

* It **extracts** a Perl program into a relational database of AST nodes,
  scopes, variables, assignments, calls and string interpolations.
* It **tracks taint** interprocedurally from sources (CGI parameters, `%ENV`,
  `@ARGV`, standard input) to dangerous sinks. `%ENV` stays a source when a
  subroutine hands `\%ENV` on as a hash reference and the caller reads a key
  from it. Option-parser fills
  (`GetOptions('file=s' => \$file)`) and loop variables over a tainted list
  carry the taint too, so `open($file)` after `--file` is reported.
* It **evaluates QL-style queries** written against those facts, in a small
  query language modelled on CodeQL's QL (`from ... where ... select ...`), with
  QLDoc metadata.
* It **reports** findings as text, CSV, JSON or **SARIF 2.1.0** - the format
  GitHub code scanning and CodeQL use.

It ships with a security query pack of ten queries covering the classic Perl
vulnerability classes.

## Requirements

* Perl 5.16 or newer (developed on 5.40)
* [`PPI`](https://metacpan.org/pod/PPI) - the Perl parser used by the extractor
* `DBI` and `DBD::SQLite` - the fact database
* `JSON::PP` (core since Perl 5.14)

All are available from CPAN; the list lives in [`cpanfile`](cpanfile):

```sh
# from a checkout of this repository
cpanm --installdeps .
```

## Quick start

```sh
# Build a database from a source tree (default source root is '.')
bin/codeql4perl database create perl-db --source-root /path/to/perl/code

# Run the security query pack
bin/codeql4perl database analyze perl-db

# Produce SARIF for code scanning
bin/codeql4perl database analyze perl-db --format sarif -o results.sarif

# Fail a CI job when anything is found
bin/codeql4perl database analyze perl-db --fail-on-findings
```

`database create` prints what it extracted:

```
codeql4perl: found 3 Perl file(s) in t/fixtures
Created CodeQL4Perl database at /tmp/q4p-e2e
  files              3
  lines              145
  nodes              418
  subs               3
  calls              53
  strings            48
  taint_flows        15
  taint sources      10
  taint sinks        31
```

`database analyze` prints one block per query - what the query looks for and how
many findings it has, or that it found none - followed by one line per finding:

```
perl/code-injection (error) - Code injection (1 finding)
  Untrusted input is evaluated as Perl code (string eval, do or require of a variable).
vulnerable/app.pl:18:1: error: Code injection: user input 'CGI/form parameter' is executed as Perl code by eval [perl/code-injection]

perl/command-injection (error) - Shell command injection (6 findings)
  Untrusted input reaches a shell command, letting an attacker run arbitrary commands.
vulnerable/app.pl:13:1: error: Shell command injection: 'CGI/form parameter' comes from user input and reaches system() [perl/command-injection]
...

perl/metrics - Database metrics
  Not a finding: counts of the facts extracted from the source tree.
  m.name  m.value
  assignments  29
  ...

Found 20 result(s) in 2 file(s) from 11 query/queries. 10 of 10 security queries reported findings.
Severity is the confidence of the query that reported a finding:
error is a definite security defect, warning a lower-confidence or
heuristic result. Both are reported: --fail-on-findings exits
non-zero for either, and --min-severity error leaves warnings out.
```

A query that ran and found nothing prints its id and description followed by
`(no findings)`, and a run with no findings omits the severity legend and the
query count, so a clean run stays short.  Finding lines keep the `file:line:column: severity: message
[query-id]` format, so they work directly with compilers' error parsers and
editor quickfix lists; the two-space indented description lines are not
findings.

## Using it in another repository

CodeQL4Perl is a plain Perl program, not a CPAN distribution: `bin/codeql4perl`
adds its own `lib/` through `FindBin`, so a checkout can be run from any
working directory. Clone it next to the project you want to analyse (or add
it as a submodule), install its dependencies, and point `--source-root` at
that project:

```sh
git clone https://github.com/<owner>/CodeQL4Perl.git ~/CodeQL4Perl
(cd ~/CodeQL4Perl && cpanm --installdeps .)

cd ~/my-perl-project
~/CodeQL4Perl/bin/codeql4perl database create /tmp/my-perl-db --source-root .
~/CodeQL4Perl/bin/codeql4perl database analyze /tmp/my-perl-db --format sarif -o results.sarif
```

Paths in the results (and in SARIF) are relative to `--source-root`, so use
the repository root as the source root when the SARIF will be uploaded to
GitHub code scanning.

### GitHub Actions

#### The workflow, copied or called

`.github/workflows/codeql4perl.yml` in this repository is the workflow, and it
runs as it is. Copy it into `.github/workflows/` of the repository to analyse:

```sh
curl -fsSL -o .github/workflows/codeql4perl.yml \
  https://raw.githubusercontent.com/nigelhorne/CodeQL4Perl/master/.github/workflows/codeql4perl.yml
```

It then scans that repository on every push and every pull request, and on a
manual run, with no other file and no edit.

The Perl version comes from the first of three sources that gives one: a
value passed to the run (a caller's `with:`, or the manual run's box), then
the optional `.github/codeql4perl-perl-version` in the scanned repository,
then 5.42. The file holds the version on its first line that is not blank or
a comment, so a repository that tests with an older Perl scans with it and
needs no copy of its own.

The run gates on `.github/codeql4perl-baseline.sarif` when that file exists.
Without it the run reports its findings, passes, and holds the SARIF as a
`codeql4perl-baseline` artifact: review it, keep the deliberate findings, and
commit it under that name. After that, a finding the file does not list fails
the job.

The whole tree is scanned, `t/` included. A repository that wants paths left
out owns `.github/codeql4perl-exclude`: one regular expression per line,
matched against the absolute path of each file, with text after `#` ignored
and each expression passed to `--exclude`. No such file means nothing is
skipped. This repository has one: its test corpus is deliberately vulnerable,
so the file skips `t/`, and the three accepted findings in `lib/` are in the
baseline that `ci.yml` reads too.

Every copy must match this file. `tools/check-workflow-copies` compares the
checkouts beside this one, or the repositories you name, with the file here,
and exits 1 when a copy differs or a named repository has none. `ci.yml`
clones the repositories known to hold a copy and runs the same check, so a fix
here cannot miss one of them. A repository that starts using a copy belongs in
that list, and in the `COPIES` value of the `copies` job.

A repository that prefers to follow the analyser as it changes keeps no copy
and calls the same file instead:

```yaml
jobs:
  scan:
    uses: nigelhorne/CodeQL4Perl/.github/workflows/codeql4perl.yml@master
    permissions:
      contents: read
      security-events: write
```

#### Writing the steps yourself

The workflow below does the same job by hand: it analyses the repository on
every push and pull request and uploads the SARIF to the **Security > Code
scanning** tab. It checks out CodeQL4Perl into `.codeql4perl` next to the
project, pins it by commit so the analyser version is reproducible, and keeps
the fact database out of the workspace with `$RUNNER_TEMP`.

```yaml
name: Perl security analysis

on:
  push:
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  codeql4perl:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7

      - name: Check out CodeQL4Perl
        uses: actions/checkout@v7
        with:
          repository: <owner>/CodeQL4Perl
          path: .codeql4perl
          ref: <commit-sha>        # pin the analyser version

      - name: Set up Perl
        uses: shogo82148/actions-setup-perl@v1
        with:
          perl: '5.38'

      - name: Install dependencies
        working-directory: .codeql4perl
        run: cpanm --notest --installdeps .

      - name: Extract facts
        run: >-
          perl .codeql4perl/bin/codeql4perl database create "$RUNNER_TEMP/perl-db"
          --source-root . --overwrite --exclude '/(?:vendor|xt)/'

      - name: Run the security queries
        run: >-
          perl .codeql4perl/bin/codeql4perl database analyze "$RUNNER_TEMP/perl-db"
          --format sarif -o results.sarif

      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
          category: codeql4perl
```

`--include` and `--exclude` are regular expressions matched against the
absolute file path, so `--exclude '/vendor/'` skips a vendored tree and
`--include '/lib/'` restricts the analysis to `lib/`. `.git`, `blib`, `local`,
`node_modules`, `_build` and similar build directories are always skipped.

To fail the job when something is found, add `--fail-on-findings` to the
analysis step and give the upload step `if: always()` so the SARIF is still
published:

```yaml
      - name: Run the security queries
        run: >-
          perl .codeql4perl/bin/codeql4perl database analyze "$RUNNER_TEMP/perl-db"
          --format sarif -o results.sarif --fail-on-findings

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
          category: codeql4perl
```

Private repositories need GitHub Advanced Security for code scanning; public
repositories can upload SARIF for free. Without code scanning the same
commands work in any CI: install the dependencies, run `database create` and
`database analyze`, and keep the text, CSV, JSON or SARIF output as a build
artifact.

## Commands

```
codeql4perl database create <db> --source-root <dir> [--include RE] [--exclude RE]
                            [--overwrite] [--no-taint] [--quiet]
codeql4perl database analyze <db> [--format text|csv|json|sarif] [-o FILE]
                            [--query <id|path>]... [--search-path <dir>]...
                            [--min-severity error|warning|note]
                            [--baseline <previous.sarif>] [--list-queries]
                            [--fail-on-findings]
codeql4perl query run <query.ql> --database <db> [--format ...] [-o FILE]
codeql4perl query list [--search-path <dir>]...
codeql4perl database print-schema <db>
codeql4perl database print-ast <file>
codeql4perl version
```

Exit codes: `0` success, `1` error (or findings with `--fail-on-findings`),
`2` unknown command.

A database records the schema version it was built with in
`codeql-database.yml`. After upgrading CodeQL4Perl, recreate it with
`database create ... --overwrite`: `database analyze` refuses a database built
by an older schema, rather than failing later with a missing-column SQL error.
It also compares the columns SQLite actually has with the current schema, so a
database that claims the current version but has lost a column is refused the
same way.

`--baseline previous.sarif` reports only findings whose fingerprint is absent
from that earlier SARIF log, so a pull request job can show just the new
results. A fingerprint is derived from the query id, file, message and the
occurrence of that message, never from line or column numbers, so edits above
a finding do not make it new. A result is also matched by place (query id,
file, line and column), so a finding the analysis now reaches from a different
source, which changes its message and fingerprint but not the sink, is still
the one the baseline recorded. It works with every output format, and
`--fail-on-findings` then means "new findings only".

## What it finds

| Query ID | Detects | CWE | Severity |
|---|---|---|---|
| `perl/command-injection` | Tainted data reaching `system`, `exec`, `qx`/backticks, `readpipe`, or two-argument `open` | 78 | error |
| `perl/code-injection` | Tainted data reaching string `eval`, `do` or `require` | 95 | error |
| `perl/sql-injection` | Tainted data interpolated into a DBI statement | 89 | error |
| `perl/path-traversal` | Tainted data controlling `open`, `unlink`, `rename`, `chmod`, ... | 22 | error |
| `perl/format-string` | Tainted data used as a `printf`/`sprintf` format | 134 | error |
| `perl/regex-injection` | Tainted data compiled with `qr//` | 1333/730 | warning |
| `perl/unsafe-deserialization` | Tainted data passed to `Storable::thaw`, `YAML::Load`, ... | 502 | error |
| `perl/insecure-randomness` | `rand`/`srand` generating tokens, passwords, salts, keys | 338 | warning |
| `perl/hardcoded-credentials` | Passwords, keys and tokens assigned literal values; a `qr//` pattern is not a value, a resource locator such as `path:/...` or a file path is not a secret, and a literal under `t/` is a test fixture, so none is reported | 798 | error |
| `perl/world-writable-file` | `chmod` with `0777`, `0666` and similar modes | 732 | warning |
| `perl/metrics` | Database statistics (a `metric` query, not a finding) | - | - |

### Suppressing a finding

An accepted finding can be marked in place with a comment on the line it is
reported at:

```perl
system("ls $dir");   # codeql4perl-ignore [perl/command-injection]
```

On a line of its own the comment applies to the next line, which suits a
multi-line call, and without a query id it silences every query's finding on
that line:

```perl
# codeql4perl-ignore [perl/path-traversal]
mkdir($dir);

mkdir($cache);       # codeql4perl-ignore
```

For a sink-based query suppression happens during extraction, so a suppressed
sink never appears in `taint_sinks`, `taint_flows` or any output format. The
literal and call-pattern queries (hard-coded credentials, insecure randomness,
world-writable file) are evaluated when the query runs: the extractor records
each comment in the `suppressions` table and the engine drops a result whose
line is silenced for that query's id. The query id is the one in brackets on
each result.

## How it works

### 1. Extraction (`lib/CodeQL4Perl/Extractor.pm`)

The extractor walks the PPI parse tree and writes facts:

* **`nodes`** - a syntax tree with one row per node (`Call`, `MethodCall`,
  `StringLiteral`, `Variable`, `Assignment`, `Sub`, `Return`, ...), each with a
  parent and a source location.
* **`subs`/`params`** - named, anonymous and method subroutines, with
  parameters recovered from `my ($a, $b) = @_` and from repeated `shift`.
* **`variables`/`var_decls`/`var_accesses`** - variables are resolved with
  Perl's lexical scoping: a `my`/`state` declaration is scoped to its
  enclosing subroutine or block, an `our`/`local` declaration names a package
  variable, and an undeclared name is a package variable of the file. Every
  read and write is recorded with its subscript chain (`$h{k}`,
  `$obj->{k}[0]`) and bound to the variable the name resolves to at that
  point.
* **`assignments`** - `variable <- expression`, recording which variables the
  expression references, which calls it makes, whether it was sanitised, and
  the primary value node (`$sql = "SELECT ..."` points at the string literal).
* **`calls`/`call_args`** - each call with a region per argument: its text,
  its variables, its nested calls, and the enclosing subroutine.
* **`strings`/`interpolations`** - string literals, heredocs, backticks and
  regexes, with each interpolated variable and the subscript chain that
  follows it. Perl gives no help here, so
  `lib/CodeQL4Perl/Interpolate.pm` scans literal bodies itself.
* **`taint_sources`/`taint_sinks`** - where user input enters and where it
  would be dangerous.
* **`expr_refs`** - which variables an expression references, and where: the
  exact node of each read, including the interpolation node for variables
  inside strings. A read inside a subscript is tagged `subscript`: it chose
  which slot the expression reads, and is not part of its value.

`bin/codeql4perl database print-ast <file>` shows the tree the extractor
builds; `database print-schema <db>` lists the relations and their columns.

#### Lexical scoping

A variable's identity is its declaration scope, not just its name. The
extractor keeps a scope stack: the file, each subroutine body, and each block.
`my $x` declares a fresh variable in the innermost scope; a use resolves to the
innermost declaration visible at that line, so

```perl
sub handler {
    my $cmd = CGI::param('cmd');
    system($cmd);          # the lexical $cmd: reported
}

sub helper {
    system($cmd);          # the package $cmd: not this handler's variable
}
```

`$cmd` in `helper` is the package variable `main::$cmd`, while the `my $cmd` in
`handler` is a different variable, so taint from one cannot reach the other.
A qualified name is resolved to the same variable: `$Foo::cmd` and `$cmd`
under `package Foo` are one package variable, so taint flows between them.
Shadowing works the same way: a `my $x` in an inner block hides an outer
`$x`, and the outer one is unchanged after the block ends. `our` and `local`
name the package variable, which is shared by the file (and package);
punctuation variables such as `$_` and `%ENV` are always file-level. A block
form `package Foo { ... }` applies only to its block: the body is extracted
under `Foo`, and the enclosing package is current again after the closing
brace.

Two names are the same variable only when they resolve to the same
declaration, which `Variable.scope` records (the node of the declaring block,
sub body or file).

### 2. Taint analysis (`lib/CodeQL4Perl/Taint.pm`)

A work-list dataflow over the extracted facts:

* **Sources**: `param()`/`getParam()` calls, `$ENV{...}`, `@ARGV`, `<STDIN>`
  and `<>`. A reference to it counts too: in `return $self->{_env} || \%ENV;`
  the `\%ENV` makes the returned hash reference untrusted, so a key read from
  it (`$self->_env->{HTTP_USER_AGENT}`) carries the taint on.
* **Sinks**: each sink kind in the table above, at the specific argument that
  is dangerous (three-argument `open` is only a path sink; two-argument `open`
  is also a shell sink; `system` takes a shell only with one argument).
  `chmod` and `utime` report their file list, not the mode or the times, and
  `printf` reports its format, not a leading filehandle (`printf STDERR $fmt`,
  `printf {$fh} $fmt`).
* **Sanitisers**: each protects only the sink kinds it is meant for, so a value
  can be clean for one sink and still tainted for another:

  | Sanitiser | Clears |
  |---|---|
  | `int`, `abs`, `looks_like_number` | every kind |
  | `quotemeta` | command, path and regex |
  | `basename` | path |
  | `uri_escape`, `uri_escape_utf8` | command and SQL |
  | `quote` (`$dbh->quote`) | SQL |

  HTML escapers (`encode_entities`, `escapeHTML`, ...) protect none of these
  sinks and are not sanitisers. Anchored validation guards such as
  `if ($name =~ /^\d+$/)` clear the variable from the guard onwards, for every
  kind. A capture is not a sanitiser: `$1`, `$2` and higher copy the matched
  variable, so they are tainted unless the pattern is anchored at both ends.
* **Propagation**: through assignments, string interpolation, list
  construction (`push`), scalar dereferences, and through calls - either a
  user subroutine's `return` statements, or an unknown call passing its
  arguments through. A `return`'s `if`/`unless` modifier is a guard, not part
  of the value it returns, so a tainted condition does not taint the result,
  and a `shift` inside an anonymous sub shifts `@_`, not `@ARGV`. Hash and
  array slots are tracked separately: taint
  stored in `$h{path}` reaches a read of `$h{path}` but not `$h{sql}`, while
  reading the container as a whole (passing `%h` to a sink) still sees the
  taint inside it. This is why SQL assembled from schema-checked identifiers
  and bound values is not reported just because the query object also holds
  the path of the file it was read from.
* **Cross-file calls**: a call to a name imported with `use Module qw(name)`
  resolves to that module's subroutine, even when another module in the tree
  defines the same name, and `Module::sub(...)` resolves to the
  package-qualified subroutine. An object built as `Class->new(...)` or
  `bless {...}, 'Class'` remembers its class, so `$obj->method(...)` resolves
  to `Class::method`. The class also follows the object when it is passed to
  another file: a helper's parameter takes the class of the argument at its
  call site, so `$obj->method(...)` inside that helper dispatches to the class
  the caller built. Targets are re-evaluated as class information arrives: a
  method call first matched by a same-named sub in the caller's package moves
  to the class's own method once the object's class is known, and a parameter
  that receives several classes tries them in call-site source order. Taint
  therefore flows through helpers and methods in other files of the same
  database, and a finding is reported at the sink inside the helper.

Interprocedural flow is handled by binding call-site arguments to callee
parameters and callee `return` statements back to callers, iterated to a fixed
point (six sweeps) with memoisation, so recursive and mutually recursive code
settles. Each flow records a **witness source node** and the variable that
carried the taint, which is why results read `'CGI/form parameter' comes from
user input`.

#### Dataflow paths

Every flow records the steps it took, not just its endpoints. Each step is an
AST node plus a kind and a description:

| Step kind | Meaning |
|---|---|
| `source` | where the untrusted value enters (`param()`, `%ENV` or `\%ENV`, `@ARGV`, stdin) |
| `assignment` | the variable that carries the value (`assigned to $dir`) |
| `interpolation` | the value is interpolated into a string (`$dir is interpolated into a string`) |
| `argument` | the value is passed to a call (`passed as argument 1 to run_command()`) |
| `parameter` | it binds to a parameter of the callee (`bound to parameter $arg of run_command()`) |
| `return` | it is returned from a subroutine |
| `call` | it comes back out of a call (`run_command() returns the tainted value`) |
| `sink` | the dangerous operation it reaches (`system() is a CommandInjection sink`) |

A path always starts at the flow's source node and ends at its sink node, so a
path-problem result can be rendered as a code flow. For
`vulnerable/pipeline.pl:20` the recorded path is:

```
vulnerable/pipeline.pl:39  CGI/form parameter                      (source)
vulnerable/pipeline.pl:39  passed as argument 1 to run_command()   (argument)
vulnerable/pipeline.pl:19  bound to parameter $arg of run_command() (parameter)
vulnerable/pipeline.pl:20  $arg is interpolated into a string       (interpolation)
vulnerable/pipeline.pl:20  qx() is a CommandInjection sink          (sink)
```

### 3. Query language (`lib/CodeQL4Perl/QL.pm`)

Queries look like CodeQL queries and compile to SQL over the database's
views. Example (`t/queries/ShellCalls.ql`):

```
/**
 * @name Shell invocations
 * @description Lists every place a shell command can be started.
 * @kind problem
 * @id example/shell-calls
 * @problem.severity note
 */

from Call c
where c.name in ("system", "exec", "qx")
select c, "shell invocation via " + c.name + "() in " + file(c) + " at line " + line(c)
```

```
$ bin/codeql4perl query run t/queries/ShellCalls.ql -d perl-db
example/shell-calls (note) - Shell invocations
vulnerable/app.pl:13:1: note: shell invocation via system() in vulnerable/app.pl at line 13 [example/shell-calls]
```

#### Syntax

```
from   Type var [, Type var]...    bind variables to relations
where  boolean expression        optional
select expression [, ...]          the result columns
```

For a query that reports a dataflow path, use `@kind path-problem` and select
`(location, source, sink, message)` - the same shape CodeQL's path queries
use:

```
from Call c, TaintFlow f
where f.kind = "CommandInjection" and c.id = f.call
select c, f.source, f.sink, "Shell command injection: " + f.via + " reaches " + c.name + "()"
```

The engine looks up the flow whose `source_node` and `sink_node` are the two
selected nodes and attaches its recorded steps; `Output` renders them as
SARIF `codeFlows`/`threadFlows`. The query language rejects a `path-problem`
query that does not select a location, a source and a sink.

* Operators: `and`, `or`, `not`, `=`, `!=`, `<`, `>`, `<=`, `>=`, `in`
  (`c.name in ("system", "exec")`), `+` for string concatenation.
* A bare variable (`select c`) selects the row's **location**; `c.name`
  selects a column. Selecting a node column prints its location; selecting a
  string produces a message.
* Functions: `text(e)`, `file(e)`, `line(e)`, `col(e)`, `matches(s, re)`,
  `contains(s, sub)`, `startsWith`, `endsWith`, `lower`, `upper`, `length`,
  and `flowsTo(source, sink)`.
* Metadata: `@name`, `@description`, `@kind` (`problem`, `metric` or `table`),
  `@id`, `@problem.severity` (or `@severity`), `@precision`, `@tags`,
  `@security-severity`. `import perl.security.taint` is accepted for
  readability.
* `@kind problem` queries must select at least a location and a message.

#### Relations available to queries

| Relation | Columns (beyond `id`) |
|---|---|
| `Node` | `kind`, `name`, `value`, `parent`, `file`, `line`, `col`, `end_line`, `end_col` |
| `Call` | `node`, `name`, `qualified`, `namespace`, `is_method`, `is_builtin`, `nargs`, `invocant`, `package`, `assignment`, `variable`, `sub`, `file`, `line`, `col`, `arg0`, `arg1`, `arg2` |
| `CallArgument` | `node`, `call`, `position`, `text`, `value`, `call_name`, `call_qualified`, `sub`, `file`, `line`, `col` |
| `Variable` | `name`, `sigil`, `base`, `scope`, `kind`, `package`, `file`, `line`, `scope_kind`, `accesses` |
| `VarAccess` | `var`, `name`, `mode`, `handle`, `sub`, `file`, `line`, `col`, `node` |
| `Assignment` | `var`, `name`, `op`, `lhs_node`, `lhs_handle`, `rhs_node`, `value`, `sanitized`, `sanitizes`, `sub`, `file`, `line`, `statement` |
| `StringLiteral` | `node`, `quote`, `value`, `interpolates`, `file`, `line` |
| `Interpolation` | `string`, `var`, `name`, `handle`, `offset`, `file`, `line`, `col`, `node` |
| `Sub` | `node`, `name`, `package`, `prototype`, `anonymous`, `is_method`, `nparams`, `body`, `file`, `line`, `col` |
| `Param` | `sub`, `name`, `position`, `line`, `node`, `sub_name` |
| `PackageDecl` | `name`, `file`, `line`, `node` |
| `Include` | `type`, `module`, `version`, `file`, `line`, `node` |
| `Import` | `module`, `name`, `package`, `file`, `line`, `node` |
| `Return` | `sub`, `expr`, `file`, `line`, `node` |
| `Literal` | `kind`, `value`, `file`, `line`, `node` |
| `TaintSource` | `node`, `kind`, `description`, `var`, `file`, `line` |
| `TaintSink` | `node`, `kind`, `description`, `arg_index`, `call`, `file`, `line` |
| `TaintFlow` | `kind`, `via`, `call`, `source`, `sink`, `source_node`, `sink_node`, `source_file`, `sink_file`, `source_line`, `sink_line`, `nsteps` |
| `TaintPathStep` | `flow`, `position`, `node`, `kind`, `description`, `node_kind`, `file`, `line`, `col`, `end_line`, `end_col` |
| `SanitizedVar` | `var`, `name`, `reason`, `file`, `line`, `node` |
| `ExprRef` | `owner_kind`, `owner_id`, `var`, `node`, `name` |
| `File` | `path`, `lines`, `bytes` |
| `Metric` | `name`, `value` |

### 4. The database

A database is a directory:

```
perl-db/
|-- codeql-database.yml     # language, extractor version, file count, LOC
|-- db-perl/perl.db         # SQLite fact store
`-- log/
```

Because it is an ordinary SQLite database, you can query it with `sqlite3`:

```sh
sqlite3 perl-db/db-perl/perl.db \
  "SELECT c.name, f.path, c.line FROM calls c JOIN files f ON f.id = c.file
   WHERE c.name = 'system'"

sqlite3 perl-db/db-perl/perl.db \
  "SELECT via, kind, source_file, source_line, sink_file, sink_line FROM TaintFlow"
```

## What is the same as CodeQL, and what is not

**Same:** the extractor/database/query split; a relational fact model with an
AST and scopes; QLDoc metadata on queries; a query language with `from`,
`where`, `select` and typed relations; taint tracking with sources, sinks,
sanitisers and full dataflow paths; `path-problem` queries whose paths become
SARIF `codeFlows`/`threadFlows`; a query pack of security queries with CWE
tags; SARIF output with rules, regions, severity and fingerprints.

**Different, by design or by necessity:**

* **No full Perl parser.** PPI is a token-level parser: it knows about
  statements, blocks and structures, not expressions, so the extractor builds
  the expression model itself. Constructs PPI cannot parse are reported, not
  silently dropped.
* **Flow sensitivity is limited to source order within a subroutine.** A
  variable is tainted at a use if the most recent preceding assignment in the
  same sub (or a parameter, or a package-level assignment) is tainted. There
  is no CFG, so branches and loops are approximated.
* **Container slots are matched textually, not evaluated.** Taint is attached
  to the subscript chain as written, so `$h{file}` taints reads of
  `$h{file}` and a read of the whole `$h` sees any slot. A key is not part of
  the value: `$h{$k}` is tainted by what was stored there, never by `$k`.
  Two spellings of the same element do not line up: `$h{'file'}`, `$h{ file }` and `$h->{file}` are
  different slots from `$h{file}`, and a flow between them is not reported.
  Keys are not evaluated either: `$h{$k}` is tracked as the literal chain
  `{$k}`, so a value stored through a computed key is not followed to a read
  with a literal key (or the reverse), and two computed keys match only when
  their source text is identical.
* **Interprocedural depth is limited to ten call hops.** Depth counts hand-offs
  between subroutines, not evaluation steps: reading a variable's own
  assignment, or a call's own argument expression, is free, so a straight chain
  of calls is followed for ten hand-offs. A flow that needs more hops is
  reported as no flow rather than as a path cut short.
* **Lexical scoping is modelled textually, not by closure analysis.** A
  declaration is visible from its line to the end of its block, and to
  subroutines defined later in the same file. `for my $x (...)` declares `$x` in
  a loop scope. Package variables are separated by file *and* package: `our
  $x` aliases only the current package's variable, so `$Foo::x` and `$Bar::x`
  in one file are different variables, while a file-scope `my` stays visible
  across a `package` line. A qualified name such as `$Foo::x` names the `$x`
  of package `Foo`, the same variable as `$x` under `package Foo`. Not
  separated by the full symbol table.
* **No context sensitivity.** Call-site binding is context-insensitive, so a
  subroutine called once with tainted data is treated as tainted everywhere.
* **Cross-file calls need an explicit name.** Only `use Module qw(name)`
  imports and package-qualified `Module::sub(...)` calls resolve to another
  file; an import belongs to the package that made it, so two packages in one
  file may import a same-named helper from different modules. A module's
  default `@EXPORT` list is not consulted. Method calls are dispatched for
  classes visible from a simple `Class->new(...)` or `bless {...}, 'Class'`
  assignment, including an object handed to a helper in another file as a call
  argument (classes are tried in call-site source order, and one target is
  followed per parameter). A `Package->method` call resolves through the
  package named in the source; an unresolved method call is not matched to a
  sub that merely shares its name, and a method's result does not inherit its
  receiver's taint, so an accessor returning user input stored in the object
  is not followed. An unresolved method call on an object whose class is
  unknown is not assumed to return its arguments when the project defines a
  sub of that name either: `$cache->get($spec)` is not a pass-through just
  because some `get` exists, though a library method such as
  `$file->child($path)`, or a call whose class is named
  (`Mojo::File->new($path)`), still passes its argument through. Inheritance, `$class->new`, and objects passed inside a
  data structure or stored for a later call are not followed.
* **Dynamic Perl is out of reach.** Symbolic references, `eval` of computed
  code, tied variables, `AUTOLOAD`, and values passing through a database or
  serialised file are not followed. Reading a file (`<$fh>`, `read_file`) is
  not a source, so data deserialised from disk is not tracked, and a postfix
  loop (`system($_) for @ARGV`) does not taint `$_`.
* **A capture follows the variable it matched.** `$1`, `$2` and higher are each
  recorded as a copy of the variable the match ran on, including a hash or
  array element target such as `$h{k} =~ /re/`. An unanchored pattern such as
  `$x =~ /(\w+)/` can capture part of an untrusted value, so the capture stays
  tainted and a sink it reaches is reported. A pattern anchored at both ends
  such as `if ($x =~ /^(\w+)$/)` captures nothing untrusted, so the capture is
  clean. The pattern can be a constant held in a variable (`my $RE =
  qr/(\w+)/; $x =~ $RE`), which gets the same rule, resolved in the scope of
  the match, so two subs can each name their own `$RE`. A `Readonly my $RE =>
  qr/.../` or `Readonly::Scalar my $RE => qr/.../` declaration is followed
  the same way: it declares its variable in its own scope, so two scopes that
  each declare one use their own pattern. A variable whose value is not a
  constant pattern is not followed. Only capture groups are followed: `@-`/`@+`
  are not.
* **A curated sanitiser and source list** (see above) rather than an open
  model: extend `%SANITIZER` (name to the sink kinds it clears, `'*'` for all),
  `%SOURCE_CALL` and `@SINKS` in `lib/CodeQL4Perl/Extractor.pm` to teach it
  more. `Taint.pm` shares the extractor's sanitiser table.
* **No compiled query packs or library modules.** Relations are always
  available; `import` lines are documentation.

## Tests

```sh
prove -Ilib t
```

507 assertions across thirty-two files: the interpolation scanner, the
extractor's facts, the taint analysis and every query against a vulnerable
fixture (all expected findings, and no findings for safe patterns such as
`quotemeta`, bound SQL parameters, validated input, multi-argument `system`, a value
kept in the hash slot it was stored in, a tainted subscript key not
tainting the value it selects, and a value read through a tainted container
(`$ENV{...}`, `$ARGV[0]`), and a key read from a `\%ENV` hash reference that a
sub returns reaching `open()` and `qr//`, still tainting, `$1` and `$2`
following the variable they matched, a value captured by an unanchored pattern
staying tainted while one captured by an anchored pattern stays clean and a
list assignment from an anchored match stays clean (even with an `or die`
message that interpolates the input) while an unanchored one stays tainted and
an unrelated tainted value in the same expression still reports, `quotemeta`
inside a `map` block clearing only the kinds it protects, a
match on a hash or array element such as `$h{k}` following that slot, and a
constant pattern held in a variable treated like the literal, two same-named
patterns in different subs each used in its own scope, and a validating
pattern in a variable clearing the value it matched, a `Readonly` pattern and
its `Readonly::Scalar` spelling each declared in two same-named scopes and
used in its own scope), the
recorded dataflow paths (ordered, source-first, sink-last, with argument and
parameter hops), the query language and its error messages, all four output
formats including SARIF `codeFlows`, lexical scoping (same-named variables in
different subs and blocks stay distinct, shadowing resolves per block), option
values from `GetOptions` reaching sinks, a file-scope `return` not warning, a `return` whose `if`/`unless` guard is tainted not tainting the returned value
while a call in that guard is still reported, a `shift` inside an anonymous sub
(with or without a prototype or an attribute) not being command-line input,
`for my $x (...)` scoping (the loop variable neither hides an outer `$x` after
the loop nor captures a later `my $x` in the same block), package variables in
two packages sharing one file staying separate while a lexical crosses the
package line, subroutine references such as `&Foo::bar` not being recorded as
variables, inline `codeql4perl-ignore` comments removing only the named
query's findings, for sink-based and literal queries alike, imported and
package-qualified calls reaching sinks in another
module, per-package import resolution when one file has two packages, class
methods reached through `new` and `bless` objects, an object built in one file
dispatching its method after being passed to a helper in another (with two
classes defining that method), a method call first matched by a same-named sub
in the caller's package that moves to the class method once the class is known,
a parameter with two classes following the first call site in source order even
when the call ids run the opposite way, a sink eight call hops from its source
still being reached while a shallower depth limit loses it, a chain one hop
past the limit staying unreported until the limit is raised, a method result
not inheriting its receiver's taint and a method name not matching an unrelated
same-named sub, each sanitiser clearing only its own sink kinds as the
`Assignment` view reports them, a list or hash of password test labels not being
a credential while a scalar of the same name is and a credential in a hash slot
being reported while a slot of another name is not, a resource locator or file
path named `$secret` not being a credential while a plain value of the same
name is and a literal under `t/` not being reported, `chmod`, `utime` and `printf` reporting only
their dangerous arguments, an unresolved method call on an unknown receiver not
passing its argument through when the project defines a sub of that name while
a library method of a name the project never defines still does, SARIF
baselines matching findings whose lines moved (including two identical
findings, with their code flows staying aligned) and findings whose reported
dataflow witness changed, the CLI end to end, that a checkout's copied workflow
still matches this repository's file (a match, an edit, a missing final newline
and a named repository with no copy), and this README's figures checked
against the tool: the self-scan of `lib/` (its line count, findings and their
locations), the sample `database create` and `database analyze` output in this
README and on the website's index page, the relations table in this README and
on the website's query-language page against `database print-schema`, that
page's sample query output, the sanitiser and sink-kind tables and the
step-kind table in this README and on the dataflow page against the extractor
and the taint pass, that page's recorded path for `vulnerable/pipeline.pl:20`,
the sweep and hop limits on it, the exit codes on the CI page, and the query tables in this README and on the website's Queries
page, plus the index page's query count, against the ids, CWE tags, severities
and counts in `ql/perl/security/`.

Runs on its own source (`bin/codeql4perl database create db --source-root lib`)
extracts 7,047 lines of Perl in about 4 seconds, most of it PPI parsing. It
reports three findings, all expected rather than bugs: a baseline log named on
the command line (`CodeQL4Perl/CLI.pm:407`), the `-o` output path passed to
`open` by `_emit` (`CLI.pm:452`), and a query file taken from `@argv`
(`CodeQL4Perl/QL.pm:212`). An analysis against the checked-in
`.github/codeql4perl-baseline.sarif`, run from the repository root as CI does
(`--source-root . --include '/lib/' --exclude '/t/'`), reports none, because
that file lists these three with paths like `lib/CodeQL4Perl/CLI.pm`. Every
one is a file the tool is asked to read or write by the person running it,
not a value from a remote request. The SQL
prepared in `CodeQL4Perl/Engine.pm:50` is not reported: it is assembled from
relation, variable and column names checked against the schema plus `?`
placeholders, and the taint that reaches the query object sits in its `file`
slot (`$query->{file}`), which the compiler never reads.

### Fuzzing

```sh
tools/fuzz-extractor --iterations 200
```

The harness reads the checked-in seeds in `t/fuzz/seeds/`, adds deterministic
mutations (`--seed`, `--iterations`) and runs each snippet through the
extractor in a child process with a per-case timeout (`--timeout`, default 5
seconds). A hang is killed and reported as a timeout, as is any non-zero exit,
and the script exits 1 if either happens. The seeds include the old `$#`
shape that used to loop forever, so that class of regression fails in seconds.
`t/17-fuzz.t` runs the whole seed corpus and a dozen mutations as part of the
normal suite.

## Layout

```
bin/codeql4perl              command line entry point
lib/CodeQL4Perl.pm           version and overview
lib/CodeQL4Perl/Schema.pm    table DDL and the query-visible relations
lib/CodeQL4Perl/Database.pm  database creation, fact insertion and reading
lib/CodeQL4Perl/Extractor.pm PPI tree -> facts, sources and sinks
lib/CodeQL4Perl/Interpolate.pm  string interpolation scanner
lib/CodeQL4Perl/Taint.pm     taint dataflow
lib/CodeQL4Perl/QL.pm        query language parser and SQL compiler
lib/CodeQL4Perl/Engine.pm    query evaluation and location resolution
lib/CodeQL4Perl/Output.pm    text, CSV, JSON and SARIF output
lib/CodeQL4Perl/CLI.pm       commands
ql/perl/security/            the security query pack (qlpack.yml + 11 queries)
t/                           tests, fixtures, fuzz seeds and an example query
tools/fuzz-extractor         fuzz/regression harness for the extractor
```
