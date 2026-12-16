package CodeQL4Perl::Schema;

# The relational schema of a CodeQL4Perl database.
#
# CodeQL databases are relational: an extractor parses source code and writes
# facts into tables, and queries are evaluated over those facts.  This module
# holds the DDL for the tables the Perl extractor populates and for the
# CodeQL-style *views* (relations) that the query language exposes to queries.

use strict;
use warnings;

our $VERSION = '1.0.0';

# ---------------------------------------------------------------------------
# Base tables (written by the extractor)
# ---------------------------------------------------------------------------

our @TABLES = (
    q{CREATE TABLE files (
        id     INTEGER PRIMARY KEY,
        path   TEXT NOT NULL UNIQUE,
        lines  INTEGER NOT NULL DEFAULT 0,
        bytes  INTEGER NOT NULL DEFAULT 0
    )},

    q{CREATE TABLE nodes (
        id       INTEGER PRIMARY KEY,
        parent   INTEGER,
        kind     TEXT NOT NULL,
        name     TEXT,
        value    TEXT,
        file     INTEGER,
        line     INTEGER,
        col      INTEGER,
        end_line INTEGER,
        end_col  INTEGER
    )},

    q{CREATE TABLE packages (
        id   INTEGER PRIMARY KEY,
        name TEXT,
        file INTEGER,
        line INTEGER,
        node INTEGER
    )},

    q{CREATE TABLE includes (
        id      INTEGER PRIMARY KEY,
        file    INTEGER,
        line    INTEGER,
        type    TEXT,
        module  TEXT,
        version TEXT,
        node    INTEGER
    )},

    q{CREATE TABLE imports (
        id      INTEGER PRIMARY KEY,
        file    INTEGER,
        package TEXT,
        line    INTEGER,
        module  TEXT,
        name    TEXT,
        node    INTEGER
    )},

    q{CREATE TABLE subs (
        id         INTEGER PRIMARY KEY,
        name       TEXT,
        package    TEXT,
        file       INTEGER,
        line       INTEGER,
        col        INTEGER,
        node       INTEGER,
        body       INTEGER,
        prototype  TEXT,
        anonymous  INTEGER NOT NULL DEFAULT 0,
        is_method  INTEGER NOT NULL DEFAULT 0,
        nparams    INTEGER NOT NULL DEFAULT 0
    )},

    q{CREATE TABLE params (
        id       INTEGER PRIMARY KEY,
        sub      INTEGER,
        var      INTEGER,
        name     TEXT,
        position INTEGER,
        node     INTEGER,
        line     INTEGER
    )},

    q{CREATE TABLE variables (
        id      INTEGER PRIMARY KEY,
        name    TEXT NOT NULL,
        file    INTEGER NOT NULL DEFAULT 0,
        package TEXT,
        sigil   TEXT,
        base    TEXT,
        scope   INTEGER NOT NULL DEFAULT 0,
        kind    TEXT NOT NULL DEFAULT 'package'
    )},

    q{CREATE TABLE var_decls (
        id        INTEGER PRIMARY KEY,
        var       INTEGER,
        decl_kind TEXT,
        sub       INTEGER,
        file      INTEGER,
        line      INTEGER,
        node      INTEGER
    )},

    q{CREATE TABLE var_accesses (
        id     INTEGER PRIMARY KEY,
        var    INTEGER,
        node   INTEGER,
        sub    INTEGER,
        file   INTEGER,
        line   INTEGER,
        col    INTEGER,
        mode   TEXT,
        handle TEXT
    )},

    q{CREATE TABLE assignments (
        id           INTEGER PRIMARY KEY,
        var          INTEGER,
        lhs_node     INTEGER,
        lhs_handle   TEXT,
        rhs_node     INTEGER,
        op           TEXT,
        sub          INTEGER,
        file         INTEGER,
        line         INTEGER,
        statement    INTEGER,
        value        INTEGER,
        sanitized    INTEGER NOT NULL DEFAULT 0,
        sanitizes    TEXT,
        source       TEXT,
        nested_calls TEXT
    )},

    q{CREATE TABLE calls (
        id         INTEGER PRIMARY KEY,
        name       TEXT,
        qualified  TEXT,
        namespace  TEXT,
        node       INTEGER,
        sub        INTEGER,
        file       INTEGER,
        line       INTEGER,
        col        INTEGER,
        is_method  INTEGER NOT NULL DEFAULT 0,
        invocant   INTEGER,
        nargs      INTEGER NOT NULL DEFAULT 0,
        is_builtin INTEGER NOT NULL DEFAULT 0,
        package    TEXT,
        assignment INTEGER,
        variable   INTEGER
    )},

    q{CREATE TABLE call_args (
        id           INTEGER PRIMARY KEY,
        call         INTEGER,
        position     INTEGER,
        node         INTEGER,
        text         TEXT,
        value        INTEGER,
        sanitized    INTEGER NOT NULL DEFAULT 0,
        sanitizes    TEXT,
        source       TEXT,
        nested_calls TEXT
    )},

    q{CREATE TABLE expr_refs (
        id         INTEGER PRIMARY KEY,
        owner_kind TEXT,
        owner_id   INTEGER,
        var        INTEGER,
        node       INTEGER,
        kind       TEXT
    )},

    q{CREATE TABLE returns (
        id           INTEGER PRIMARY KEY,
        sub          INTEGER,
        node         INTEGER,
        expr         INTEGER,
        file         INTEGER,
        line         INTEGER,
        sanitized    INTEGER NOT NULL DEFAULT 0,
        sanitizes    TEXT,
        source       TEXT,
        nested_calls TEXT
    )},

    q{CREATE TABLE sanitized_vars (
        id     INTEGER PRIMARY KEY,
        var    INTEGER,
        file   INTEGER,
        line   INTEGER,
        node   INTEGER,
        reason TEXT
    )},

    q{CREATE TABLE literals (
        id    INTEGER PRIMARY KEY,
        kind  TEXT,
        value TEXT,
        file  INTEGER,
        line  INTEGER,
        node  INTEGER
    )},

    q{CREATE TABLE strings (
        id           INTEGER PRIMARY KEY,
        node         INTEGER,
        quote        TEXT,
        value        TEXT,
        interpolates INTEGER NOT NULL DEFAULT 0,
        file         INTEGER,
        line         INTEGER
    )},

    q{CREATE TABLE interpolations (
        id      INTEGER PRIMARY KEY,
        string  INTEGER,
        var     INTEGER,
        handle  TEXT,
        offset  INTEGER,
        line    INTEGER,
        col     INTEGER,
        node    INTEGER
    )},

    q{CREATE TABLE taint_sources (
        id          INTEGER PRIMARY KEY,
        node        INTEGER,
        kind        TEXT,
        description TEXT,
        var         INTEGER,
        file        INTEGER,
        line        INTEGER
    )},

    q{CREATE TABLE taint_sinks (
        id          INTEGER PRIMARY KEY,
        node        INTEGER,
        kind        TEXT,
        description TEXT,
        arg_index   INTEGER,
        call        INTEGER,
        file        INTEGER,
        line        INTEGER
    )},

    q{CREATE TABLE taint_flows (
        id          INTEGER PRIMARY KEY,
        source      INTEGER,
        sink        INTEGER,
        kind        TEXT,
        via         TEXT,
        call        INTEGER,
        source_node INTEGER,
        sink_node   INTEGER
    )},

    q{CREATE TABLE taint_steps (
        id          INTEGER PRIMARY KEY,
        flow        INTEGER,
        position    INTEGER,
        node        INTEGER,
        kind        TEXT,
        description TEXT
    )},

    q{CREATE TABLE metrics (
        name  TEXT PRIMARY KEY,
        value TEXT
    )},

    q{CREATE TABLE suppressions (
        id       INTEGER PRIMARY KEY,
        file     INTEGER,
        line     INTEGER,
        query_id TEXT
    )},
);

our @INDEXES = (
    'CREATE INDEX idx_nodes_file ON nodes(file)',
    'CREATE INDEX idx_nodes_parent ON nodes(parent)',
    'CREATE INDEX idx_nodes_kind ON nodes(kind)',
    'CREATE INDEX idx_calls_name ON calls(name)',
    'CREATE INDEX idx_calls_file ON calls(file)',
    'CREATE INDEX idx_calls_assignment ON calls(assignment)',
    'CREATE INDEX idx_call_args_call ON call_args(call)',
    'CREATE INDEX idx_call_args_node ON call_args(node)',
    'CREATE INDEX idx_assign_var ON assignments(var)',
    'CREATE INDEX idx_assign_file ON assignments(file)',
    'CREATE INDEX idx_var_access_var ON var_accesses(var)',
    'CREATE INDEX idx_expr_refs_owner ON expr_refs(owner_kind, owner_id)',
    'CREATE INDEX idx_expr_refs_var ON expr_refs(var)',
    'CREATE INDEX idx_interp_string ON interpolations(string)',
    'CREATE INDEX idx_flows_sink ON taint_flows(sink_node)',
    'CREATE INDEX idx_flows_source ON taint_flows(source_node)',
    'CREATE INDEX idx_taint_steps_flow ON taint_steps(flow, position)',
    'CREATE INDEX idx_taint_steps_node ON taint_steps(node)',
    'CREATE INDEX idx_strings_node ON strings(node)',
    'CREATE INDEX idx_var_decls_var ON var_decls(var)',
    'CREATE INDEX idx_variables_scope ON variables(scope, name)',
    'CREATE INDEX idx_variables_name ON variables(name)',
    'CREATE INDEX idx_variables_file ON variables(file)',
    'CREATE INDEX idx_params_var ON params(var)',
    'CREATE INDEX idx_returns_sub ON returns(sub)',
    'CREATE INDEX idx_sanitized_var ON sanitized_vars(var)',
    'CREATE INDEX idx_sinks_call ON taint_sinks(call)',
    'CREATE INDEX idx_imports_file ON imports(file)',
    'CREATE INDEX idx_suppressions_file ON suppressions(file, line)',
);

# ---------------------------------------------------------------------------
# Queries see these relations.  Every view carries an `entity` column: the id
# of the AST node that gives the row its source location.  Selecting a bare
# relation variable (`select c`) selects its entity.
# ---------------------------------------------------------------------------

our @VIEWS = (
    q{CREATE VIEW Node AS
      SELECT n.id, n.id AS entity, n.kind, n.name, n.value, n.parent,
             f.path AS file, n.line, n.col, n.end_line, n.end_col
      FROM nodes n LEFT JOIN files f ON f.id = n.file},

    q{CREATE VIEW Call AS
      SELECT c.id, c.node AS entity, c.node, c.name, c.qualified, c.namespace,
             c.is_method, c.is_builtin, c.nargs, c.invocant, c.package,
             c.assignment, c.variable,
             c.sub, f.path AS file, c.line, c.col,
             (SELECT a.node FROM call_args a WHERE a.call = c.id AND a.position = 0) AS arg0,
             (SELECT a.node FROM call_args a WHERE a.call = c.id AND a.position = 1) AS arg1,
             (SELECT a.node FROM call_args a WHERE a.call = c.id AND a.position = 2) AS arg2
      FROM calls c LEFT JOIN files f ON f.id = c.file},

    q{CREATE VIEW CallArgument AS
      SELECT a.id, a.node AS entity, a.node, a.call, a.position, a.text, a.value,
             c.name AS call_name, c.qualified AS call_qualified,
             c.sub, f.path AS file, n.line, n.col
      FROM call_args a
      JOIN calls c ON c.id = a.call
      LEFT JOIN nodes n ON n.id = a.node
      LEFT JOIN files f ON f.id = c.file},

    q{CREATE VIEW Variable AS
      SELECT v.id, v.name, v.sigil, v.base, v.scope, v.kind, v.package,
             (SELECT d.node FROM var_decls d WHERE d.var = v.id ORDER BY d.id LIMIT 1) AS entity,
             (SELECT d.file FROM var_decls d WHERE d.var = v.id ORDER BY d.id LIMIT 1) AS file,
             (SELECT d.line FROM var_decls d WHERE d.var = v.id ORDER BY d.id LIMIT 1) AS line,
             n.kind AS scope_kind,
             (SELECT COUNT(*) FROM var_accesses a WHERE a.var = v.id) AS accesses
      FROM variables v LEFT JOIN nodes n ON n.id = v.scope},

    q{CREATE VIEW VarAccess AS
      SELECT a.id, a.node AS entity, a.var, v.name AS name, a.mode, a.handle,
             a.sub, f.path AS file, a.line, a.col, a.node
      FROM var_accesses a
      JOIN variables v ON v.id = a.var
      LEFT JOIN files f ON f.id = a.file},

    q{CREATE VIEW Assignment AS
      SELECT s.id, s.statement AS entity, s.var, v.name AS name, s.op,
             s.lhs_node, s.lhs_handle, s.rhs_node, s.value, s.sanitized,
             s.sanitizes, s.sub,
             f.path AS file, s.line, s.statement
      FROM assignments s
      JOIN variables v ON v.id = s.var
      LEFT JOIN files f ON f.id = s.file},

    q{CREATE VIEW StringLiteral AS
      SELECT s.id, s.node AS entity, s.node, s.quote, s.value, s.interpolates,
             f.path AS file, s.line
      FROM strings s LEFT JOIN files f ON f.id = s.file},

    q{CREATE VIEW Interpolation AS
      SELECT i.id, i.node AS entity, i.string, i.var, v.name AS name, i.handle,
             i.offset, f.path AS file, i.line, i.col, i.node
      FROM interpolations i
      JOIN variables v ON v.id = i.var
      LEFT JOIN strings s ON s.id = i.string
      LEFT JOIN files f ON f.id = s.file},

    q{CREATE VIEW Sub AS
      SELECT s.id, s.node AS entity, s.node, s.name, s.package, s.prototype,
             s.anonymous, s.is_method, s.nparams, s.body,
             f.path AS file, s.line, s.col
      FROM subs s LEFT JOIN files f ON f.id = s.file},

    q{CREATE VIEW Param AS
      SELECT p.id, p.node AS entity, p.sub, p.name, p.position, p.line, p.node,
             s.name AS sub_name
      FROM params p LEFT JOIN subs s ON s.id = p.sub},

    q{CREATE VIEW PackageDecl AS
      SELECT p.id, p.node AS entity, p.name, f.path AS file, p.line, p.node
      FROM packages p LEFT JOIN files f ON f.id = p.file},

    q{CREATE VIEW Import AS
      SELECT i.id, NULL AS entity, i.module, i.name, i.package,
             f.path AS file, i.line, i.node
      FROM imports i LEFT JOIN files f ON f.id = i.file},

    q{CREATE VIEW Include AS
      SELECT i.id, i.node AS entity, i.type, i.module, i.version,
             f.path AS file, i.line, i.node
      FROM includes i LEFT JOIN files f ON f.id = i.file},

    q{CREATE VIEW Return AS
      SELECT r.id, r.node AS entity, r.sub, r.expr, f.path AS file, r.line, r.node
      FROM returns r LEFT JOIN files f ON f.id = r.file},

    q{CREATE VIEW Literal AS
      SELECT l.id, l.node AS entity, l.kind, l.value, f.path AS file, l.line, l.node
      FROM literals l LEFT JOIN files f ON f.id = l.file},

    q{CREATE VIEW TaintSource AS
      SELECT t.id, t.node AS entity, t.node, t.kind, t.description, t.var,
             f.path AS file, t.line
      FROM taint_sources t LEFT JOIN files f ON f.id = t.file},

    q{CREATE VIEW TaintSink AS
      SELECT t.id, t.node AS entity, t.node, t.kind, t.description, t.arg_index,
             t.call, f.path AS file, t.line
      FROM taint_sinks t LEFT JOIN files f ON f.id = t.file},

    q{CREATE VIEW SanitizedVar AS
      SELECT s.id, s.node AS entity, s.var, v.name AS name, s.reason,
             f.path AS file, s.line, s.node
      FROM sanitized_vars s
      JOIN variables v ON v.id = s.var
      LEFT JOIN files f ON f.id = s.file},

    q{CREATE VIEW TaintFlow AS
      SELECT t.id, t.sink_node AS entity, t.kind, t.via, t.call,
             t.source, t.sink, t.source_node, t.sink_node,
             fs.path AS source_file, ts.path AS sink_file,
             ns.line AS source_line, nt.line AS sink_line,
             (SELECT COUNT(*) FROM taint_steps s WHERE s.flow = t.id) AS nsteps
      FROM taint_flows t
      LEFT JOIN nodes ns ON ns.id = t.source_node
      LEFT JOIN nodes nt ON nt.id = t.sink_node
      LEFT JOIN files fs ON fs.id = ns.file
      LEFT JOIN files ts ON ts.id = nt.file},

    q{CREATE VIEW TaintPathStep AS
      SELECT s.id, s.node AS entity, s.flow, s.position, s.node, s.kind,
             s.description, n.kind AS node_kind, f.path AS file,
             n.line, n.col, n.end_line, n.end_col
      FROM taint_steps s
      LEFT JOIN nodes n ON n.id = s.node
      LEFT JOIN files f ON f.id = n.file},

    q{CREATE VIEW File AS
      SELECT f.id, NULL AS entity, f.path, f.lines, f.bytes
      FROM files f},

    q{CREATE VIEW ExprRef AS
      SELECT r.id, r.node AS entity, r.owner_kind, r.owner_id, r.var, r.node,
             v.name AS name
      FROM expr_refs r LEFT JOIN variables v ON v.id = r.var},

    q{CREATE VIEW Metric AS
      SELECT m.name, m.value FROM metrics m},
);

# Columns that hold node ids, so a query selecting them gets a source location
# rather than a bare integer.
our %NODE_COLUMNS = (
    Node        => { id => 1 },
    Call        => { node => 1, invocant => 1, arg0 => 1, arg1 => 1, arg2 => 1 },
    CallArgument => { node => 1, value => 1 },
    Variable    => { entity => 1 },
    VarAccess   => { node => 1 },
    Assignment  => { lhs_node => 1, rhs_node => 1, statement => 1, value => 1 },
    StringLiteral => { node => 1 },
    Interpolation => { node => 1 },
    Sub         => { node => 1, body => 1 },
    Param       => { node => 1 },
    PackageDecl => { node => 1 },
    Include     => { node => 1 },
    Import      => { node => 1 },
    Return      => { node => 1, expr => 1 },
    Literal     => { node => 1 },
    TaintSource => { node => 1 },
    TaintSink   => { node => 1, call => 1 },
    SanitizedVar => { node => 1 },
    TaintFlow   => { source => 1, sink => 1, source_node => 1, sink_node => 1 },
    TaintPathStep => { node => 1 },
    ExprRef     => { node => 1 },
);

our %RELATION_DOC = (
    Node          => 'Every AST node: kind, name, value, parent and location.',
    Call          => 'Function, builtin and method calls with their argument node ids.',
    CallArgument  => 'One argument of one call: position, node and source text.',
    Variable      => 'Perl variables with their sigil, lexical scope and kind (lexical or package).',
    VarAccess     => 'A read or write of a variable at a particular node.',
    Assignment    => 'An assignment to a variable, with its right-hand side node.',
    StringLiteral => 'String literals, including heredocs, with interpolation flag.',
    Interpolation => 'A variable interpolated into a string, qr//, backticks or heredoc.',
    Sub           => 'Named, anonymous and method subroutines.',
    Param         => 'Parameters of a subroutine, in declaration order.',
    PackageDecl   => 'package statements.',
    Include       => 'use, require and no statements.',
    Import        => 'Names imported from a module by a use statement into the current package.',
    Return        => 'return statements and the expression they return.',
    Literal       => 'Numeric, string and regex literals.',
    TaintSource   => 'Nodes where untrusted input enters the program.',
    TaintSink     => 'Nodes where untrusted input is dangerous.',
    SanitizedVar  => 'Variables that a validation guard (for example an anchored regex check) makes safe.',
    TaintFlow      => 'A dataflow path from a source to a sink (empty until analysis runs).',
    TaintPathStep  => 'One ordered step of a taint flow: source, assignment, interpolation, argument, parameter, return or sink.',
    File          => 'Source files in the database.',
    ExprRef       => 'Variables referenced by an expression (assignment RHS, call argument, return).',
    Metric        => 'Summary metrics about the database.',
);

sub relations {
    return [ sort keys %RELATION_DOC ];
}

sub relation_doc {
    my ($relation) = @_;
    return $RELATION_DOC{$relation};
}

sub is_relation {
    my ($relation) = @_;
    return exists $RELATION_DOC{$relation};
}

sub is_node_column {
    my ($relation, $column) = @_;
    return 0 unless exists $NODE_COLUMNS{$relation};
    return $NODE_COLUMNS{$relation}{$column} ? 1 : 0;
}

# The columns each CREATE TABLE above declares, as [table, [columns...]]
# pairs.  Database::open compares these with the columns SQLite actually has,
# so a database that lost a column is refused with the recreate message
# instead of failing later with a raw "no such column".  Parsing this module's
# own DDL keeps the list in step with the schema.
sub expected_columns {
    my @tables;
    for my $ddl (@TABLES) {
        my ($name, $body) = $ddl =~ /^CREATE TABLE\s+(\w+)\s*\((.*)\)\s*$/s
            or next;
        my @columns;
        for my $line (split /\n/, $body) {
            next if $line =~ /^\s*(?:PRIMARY|UNIQUE|CHECK|CONSTRAINT|FOREIGN)\b/;
            push @columns, $1 if $line =~ /^\s*(\w+)\s+\w/;
        }
        push @tables, [$name, \@columns];
    }
    return @tables;
}

1;
