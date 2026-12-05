package CodeQL4Perl::QL;

# The CodeQL4Perl query language: a small, CodeQL-shaped query language.
#
#   /**
#    * @name Command injection
#    * @description Untrusted input reaches a shell command.
#    * @kind problem
#    * @id perl/command-injection
#    * @problem.severity error
#    * @tags security external/cwe/cwe-78
#    */
#
#   import perl.security.taint
#
#   from Call c, TaintFlow f
#   where f.sink = c.node
#     and c.name in ("system", "exec")
#     and f.kind = "CommandInjection"
#   select c, f.source, "Command injection: " + text(f.source) + " reaches " + c.name + "()"
#
# Clauses:
#   from   Type var [, Type var]...   bind variables to relations
#   where  a boolean expression
#   select the columns of each result
#
# Expressions support and/or/not, =, !=, <, >, <=, >=, "in", string
# concatenation with +, and the functions text(), file(), line(), col(),
# matches(), contains(), startsWith(), endsWith(), lower(), upper(), length()
# and flowsTo().  Queries compile to SQL over the database's views, so the
# database engine does the evaluation.

use strict;
use warnings;

use CodeQL4Perl::Schema;

our $VERSION = '1.0.0';

our %FUNCTION_TYPE = (
    text      => 'string',
    file      => 'string',
    line      => 'number',
    col       => 'number',
    matches   => 'boolean',
    contains  => 'boolean',
    startsWith => 'boolean',
    endsWith  => 'boolean',
    lower     => 'string',
    upper     => 'string',
    length    => 'number',
    flowsTo   => 'boolean',
);

our %COMPARISON = map { $_ => 1 } qw(= != < > <= >=);

# ---------------------------------------------------------------------------
# Lexing
# ---------------------------------------------------------------------------

sub _unescape {
    my ($s) = @_;
    $s =~ s/\\n/\n/g;
    $s =~ s/\\t/\t/g;
    $s =~ s/\\"/"/g;
    $s =~ s/\\\\/\\/g;
    return $s;
}

sub tokenize {
    my ($src) = @_;
    my @tokens;
    pos($src) = 0;
    my $len = length $src;

    while (pos($src) < $len) {
        next if $src =~ /\G\s+/gc;
        next if $src =~ /\G\/\/[^\n]*/gc;
        next if $src =~ /\G\/\*.*?\*\//gcs;
        if ($src =~ /\G"((?:[^"\\]|\\.)*)"/gc) {
            push @tokens, { t => 'str', v => _unescape($1) };
            next;
        }
        if ($src =~ /\G(\d+)/gc) {
            push @tokens, { t => 'num', v => $1 };
            next;
        }
        if ($src =~ /\G([A-Za-z_][A-Za-z0-9_]*)/gc) {
            push @tokens, { t => 'ident', v => $1 };
            next;
        }
        if ($src =~ /\G(<=|>=|!=|=~|==|<|>|=|\+|-|\(|\)|,|\.)/gc) {
            push @tokens, { t => 'punct', v => $1 };
            next;
        }
        my $near = substr($src, pos($src) // 0, 24);
        die "query syntax error: unexpected character near '$near'\n";
    }
    return \@tokens;
}

# ---------------------------------------------------------------------------
# Metadata
# ---------------------------------------------------------------------------

sub split_metadata {
    my ($text) = @_;

    $text =~ /\A\s*\/\*\*(.*?)\*\//s
        or die "query is missing its QLDoc metadata block (/** \@name ... */)\n";
    my $doc  = $1;
    my $body = substr($text, length($&));

    my %meta;
    my @tags;
    my $current;    # the tag that continuation lines belong to
    for my $line (split /\n/, $doc) {
        $line =~ s/^\s*\*\s?//;
        $line =~ s/\s+$//;
        if ($line =~ /^\@([A-Za-z0-9_.-]+)\s*(.*)$/) {
            my ($key, $value) = ($1, $2);
            if ($key eq 'tags') {
                push @tags, grep { length } split /\s+/, $value;
                $current = undef;
            }
            elsif ($key =~ /^problem\.(.+)$/) {
                $meta{$1} //= $value;
                $current = $1;
            }
            else {
                $meta{$key} //= $value;
                $current = $key;
            }
            next;
        }
        # QLDoc wraps a long tag such as @description over several lines;
        # they continue the previous tag instead of starting a new one.
        next unless defined $current && length $line;
        $meta{$current} = length($meta{$current} // '')
            ? "$meta{$current} $line"
            : $line;
    }
    $meta{tags} = \@tags;

    for my $key (grep { defined $meta{$_} && !ref $meta{$_} } keys %meta) {
        $meta{$key} =~ s/\s+/ /g;
        $meta{$key} =~ s/^ | $//g;
    }

    for my $required (qw(id name description kind)) {
        die 'query metadata is missing @' . $required . "\n"
            unless defined $meta{$required} && length $meta{$required};
    }
    $meta{kind} = 'problem' unless $meta{kind} =~ /^(?:problem|path-problem|metric|table)$/;
    $meta{severity} //= 'warning';

    return (\%meta, $body);
}

# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

sub parse_text {
    my ($class, $text) = @_;
    my ($meta, $body) = split_metadata($text);

    # `import perl.security.taint` lines are accepted for readability.
    $body =~ s/^\s*import\s+[A-Za-z0-9_.:*]+\s*;?\s*$//mg;

    my $tokens = tokenize($body);
    my $state = { tokens => $tokens, i => 0 };
    my $query = { meta => $meta, from => [], where => undef, select => [] };

    my $first = _peek($state);
    die "query has no 'from' clause\n"
        unless $first && $first->{t} eq 'ident' && $first->{v} eq 'from';

    $query->{from} = _parse_from($state);

    my $next = _peek($state);
    if ($next && $next->{t} eq 'ident' && $next->{v} eq 'where') {
        _advance($state);
        $query->{where} = _parse_expr($state, 0);
    }

    $next = _peek($state);
    die "query has no 'select' clause\n"
        unless $next && $next->{t} eq 'ident' && $next->{v} eq 'select';
    _advance($state);

    my @select;
    while (1) {
        push @select, _parse_expr($state, 0);
        my $t = _peek($state);
        last unless $t && $t->{t} eq 'punct' && $t->{v} eq ',';
        _advance($state);
    }
    $query->{select} = \@select;

    my $leftover = _peek($state);
    if ($leftover) {
        die "query syntax error: unexpected '$leftover->{v}' after select\n";
    }

    die "query must select at least one column\n" unless @{ $query->{select} };
    return $query;
}

sub parse_file {
    my ($class, $file) = @_;
    open my $fh, '<', $file or die "cannot read query $file: $!\n";
    local $/;
    my $text = <$fh>;
    close $fh;
    my $query = $class->parse_text($text);
    $query->{file} = $file;
    $query->{id} = $query->{meta}{id};
    return $query;
}

sub _peek {
    my ($state) = @_;
    return $state->{tokens}[ $state->{i} ];
}

sub _advance {
    my ($state) = @_;
    return $state->{tokens}[ $state->{i}++ ];
}

sub _expect_ident {
    my ($state) = @_;
    my $tok = _advance($state);
    die "query syntax error: expected a name, got "
        . ($tok ? "'$tok->{v}'" : 'end of query') . "\n"
        unless $tok && $tok->{t} eq 'ident';
    return $tok->{v};
}

sub _expect_punct {
    my ($state, $punct) = @_;
    my $tok = _advance($state);
    die "query syntax error: expected '$punct'\n"
        unless $tok && $tok->{t} eq 'punct' && $tok->{v} eq $punct;
    return 1;
}

sub _parse_from {
    my ($state) = @_;
    _advance($state);    # from
    my @decls;
    while (1) {
        my $type = _expect_ident($state);
        my $var  = _expect_ident($state);
        push @decls, { rel => $type, var => $var };
        my $t = _peek($state);
        last unless $t && $t->{t} eq 'punct' && $t->{v} eq ',';
        _advance($state);
    }
    return \@decls;
}

my %PRECEDENCE = (
    or  => 1,
    and => 2,
    not => 3,
    cmp => 4,
    add => 5,
);

sub _parse_expr {
    my ($state, $min_prec) = @_;

    my $left = _parse_unary($state);

    while (1) {
        my $tok = _peek($state);
        last unless $tok;

        if ($tok->{t} eq 'ident' && $tok->{v} eq 'or' && $PRECEDENCE{or} >= $min_prec) {
            _advance($state);
            my $right = _parse_expr($state, $PRECEDENCE{or} + 1);
            $left = { k => 'or', l => $left, r => $right };
            next;
        }
        if ($tok->{t} eq 'ident' && $tok->{v} eq 'and' && $PRECEDENCE{and} >= $min_prec) {
            _advance($state);
            my $right = _parse_expr($state, $PRECEDENCE{and} + 1);
            $left = { k => 'and', l => $left, r => $right };
            next;
        }
        if ($tok->{t} eq 'ident' && $tok->{v} eq 'in' && $PRECEDENCE{cmp} >= $min_prec) {
            _advance($state);
            _expect_punct($state, '(');
            my @values;
            while (1) {
                my $v = _advance($state);
                die "query syntax error: 'in' expects a list of literals\n"
                    unless $v && ($v->{t} eq 'str' or $v->{t} eq 'num');
                push @values, $v;
                my $n = _peek($state);
                last unless $n && $n->{t} eq 'punct' && $n->{v} eq ',';
                _advance($state);
            }
            _expect_punct($state, ')');
            $left = { k => 'in', l => $left, list => \@values };
            next;
        }
        if ($tok->{t} eq 'punct' && $COMPARISON{ $tok->{v} } && $PRECEDENCE{cmp} >= $min_prec) {
            my $op = _advance($state)->{v};
            my $right = _parse_expr($state, $PRECEDENCE{cmp} + 1);
            $left = { k => 'cmp', op => $op, l => $left, r => $right };
            next;
        }
        if ($tok->{t} eq 'punct' && ($tok->{v} eq '+' or $tok->{v} eq '-')
            && $PRECEDENCE{add} >= $min_prec) {
            my $op = _advance($state)->{v};
            my $right = _parse_expr($state, $PRECEDENCE{add} + 1);
            $left = { k => $op eq '+' ? 'concat' : 'sub', l => $left, r => $right };
            next;
        }
        last;
    }

    return $left;
}

sub _parse_unary {
    my ($state) = @_;
    my $tok = _peek($state);
    if ($tok && $tok->{t} eq 'ident' && $tok->{v} eq 'not') {
        _advance($state);
        return { k => 'not', e => _parse_unary($state) };
    }
    return _parse_primary($state);
}

sub _parse_primary {
    my ($state) = @_;
    my $tok = _advance($state);
    die "query syntax error: unexpected end of query\n" unless $tok;

    if ($tok->{t} eq 'str') { return { k => 'str', v => $tok->{v} } }
    if ($tok->{t} eq 'num') { return { k => 'num', v => $tok->{v} } }

    if ($tok->{t} eq 'punct' && $tok->{v} eq '(') {
        my $expr = _parse_expr($state, 0);
        _expect_punct($state, ')');
        return { k => 'paren', e => $expr };
    }

    if ($tok->{t} eq 'ident') {
        my $name = $tok->{v};
        my $next = _peek($state);

        if ($next && $next->{t} eq 'punct' && $next->{v} eq '(') {
            _advance($state);
            my @args;
            my $t = _peek($state);
            unless ($t && $t->{t} eq 'punct' && $t->{v} eq ')') {
                while (1) {
                    push @args, _parse_expr($state, 0);
                    my $n = _peek($state);
                    last unless $n && $n->{t} eq 'punct' && $n->{v} eq ',';
                    _advance($state);
                }
            }
            _expect_punct($state, ')');
            return { k => 'func', name => $name, args => \@args };
        }

        if ($next && $next->{t} eq 'punct' && $next->{v} eq '.') {
            _advance($state);
            my $col = _expect_ident($state);
            return { k => 'attr', var => $name, name => $col };
        }

        return { k => 'var', name => $name };
    }

    die "query syntax error: unexpected '$tok->{v}'\n";
}

# ---------------------------------------------------------------------------
# Compilation to SQL
# ---------------------------------------------------------------------------

sub _view_columns {
    my ($dbh, $view) = @_;
    my $sth = $dbh->prepare("SELECT * FROM $view LIMIT 0");
    $sth->execute;
    my @cols = @{ $sth->{NAME} };
    $sth->finish;
    return [ map { lc $_ } @cols ];
}

sub compile {
    my ($class, $query, $dbh) = @_;

    my %relation_of;
    my @from_sql;
    my %columns;

    for my $decl (@{ $query->{from} }) {
        my ($rel, $var) = ($decl->{rel}, $decl->{var});
        unless (CodeQL4Perl::Schema::is_relation($rel)) {
            my @known = @{ CodeQL4Perl::Schema::relations() };
            die "unknown relation '$rel' in from clause\n"
                . "known relations: " . join(', ', @known) . "\n";
        }
        if (my $other = $relation_of{$var}) {
            die "variable '$var' is declared twice in the from clause\n";
        }
        $relation_of{$var} = $rel;
        $columns{$var} = _view_columns($dbh, $rel);
        push @from_sql, "$rel AS $var";
    }

    # Bind parameters are positional in the final SQL text, so the select
    # clause's literals must be collected before the where clause's.
    my @select_bind;
    my (@select_sql, @select_types, @labels);
    for my $expr (@{ $query->{select} }) {
        my ($sql, $type) = _compile_value($expr, \%relation_of, \%columns, \@select_bind);
        push @select_sql, $sql;
        push @select_types, $type;
        push @labels, _label($expr);
    }

    my @where_bind;
    my $where = defined $query->{where}
        ? _compile_bool($query->{where}, \%relation_of, \%columns, \@where_bind)
        : undef;

    my @bind = (@select_bind, @where_bind);

    if ($query->{meta}{kind} eq 'problem' && @select_types < 2) {
        die "a \@kind problem query must select a location and a message\n";
    }
    if ($query->{meta}{kind} eq 'path-problem') {
        die "a \@kind path-problem query must select "
            . "(location, source, sink, message)\n"
            unless @select_types >= 4
                && $select_types[0] eq 'node'
                && $select_types[1] eq 'node'
                && $select_types[2] eq 'node';
    }

    my $sql = 'SELECT DISTINCT ' . join(', ', @select_sql)
        . ' FROM ' . join(', ', @from_sql)
        . (defined $where ? " WHERE $where" : '');

    return {
        sql        => $sql,
        bind       => \@bind,
        columns    => \@select_types,
        labels     => \@labels,
        relations  => \%relation_of,
    };
}

sub _compile_bool {
    my ($expr, $rel, $cols, $bind) = @_;

    my $k = $expr->{k};
    if ($k eq 'and' or $k eq 'or') {
        my $op = $k eq 'and' ? 'AND' : 'OR';
        my $l = _compile_bool($expr->{l}, $rel, $cols, $bind);
        my $r = _compile_bool($expr->{r}, $rel, $cols, $bind);
        return "($l $op $r)";
    }
    if ($k eq 'not') {
        return '(NOT ' . _compile_bool($expr->{e}, $rel, $cols, $bind) . ')';
    }
    if ($k eq 'paren') {
        return _compile_bool($expr->{e}, $rel, $cols, $bind);
    }
    if ($k eq 'cmp') {
        my ($l) = _compile_value($expr->{l}, $rel, $cols, $bind);
        my ($r) = _compile_value($expr->{r}, $rel, $cols, $bind);
        return "($l $expr->{op} $r)";
    }
    if ($k eq 'in') {
        my ($l) = _compile_value($expr->{l}, $rel, $cols, $bind);
        my @values;
        for my $v (@{ $expr->{list} }) {
            push @$bind, $v->{v};
            push @values, '?';
        }
        return "($l IN (" . join(', ', @values) . "))";
    }
    if ($k eq 'func') {
        my $type = $FUNCTION_TYPE{ $expr->{name} };
        die "unknown function '$expr->{name}'\n" unless defined $type;
        die "'$expr->{name}' returns a $type, not a boolean\n"
            if $type ne 'boolean' && $type ne 'string' && $type ne 'number';
        my ($sql) = _compile_value($expr, $rel, $cols, $bind);
        return "($sql)";
    }
    die "query error: expression is not a condition\n";
}

sub _compile_value {
    my ($expr, $rel, $cols, $bind) = @_;

    my $k = $expr->{k};

    if ($k eq 'str' or $k eq 'num') {
        push @$bind, $expr->{v};
        return ('?', $k eq 'str' ? 'string' : 'number');
    }

    if ($k eq 'var') {
        my $name = $expr->{name};
        my $relation = $rel->{$name}
            or die "unknown variable '$name' (not declared in the from clause)\n";
        return ("$name.entity", 'node');
    }

    if ($k eq 'attr') {
        my ($name, $col) = ($expr->{var}, $expr->{name});
        my $relation = $rel->{$name}
            or die "unknown variable '$name' (not declared in the from clause)\n";
        my $columns = $cols->{$name};
        unless (grep { $_ eq lc $col } @$columns) {
            die "relation $relation has no column '$col'\n"
                . "available columns: " . join(', ', @$columns) . "\n";
        }
        my $type = CodeQL4Perl::Schema::is_node_column($relation, $col)
            ? 'node' : 'scalar';
        return ("$name.$col", $type);
    }

    if ($k eq 'paren') {
        return _compile_value($expr->{e}, $rel, $cols, $bind);
    }

    if ($k eq 'concat') {
        my ($l, $lt) = _compile_value($expr->{l}, $rel, $cols, $bind);
        my ($r, $rt) = _compile_value($expr->{r}, $rel, $cols, $bind);
        $l = _as_text($expr->{l}, $l, $lt, $rel, $cols, $bind);
        $r = _as_text($expr->{r}, $r, $rt, $rel, $cols, $bind);
        return ("($l || $r)", 'string');
    }

    if ($k eq 'sub') {
        my ($l) = _compile_value($expr->{l}, $rel, $cols, $bind);
        my ($r) = _compile_value($expr->{r}, $rel, $cols, $bind);
        return ("($l - $r)", 'number');
    }

    if ($k eq 'func') {
        return _compile_function($expr, $rel, $cols, $bind);
    }

    if ($k eq 'cmp' or $k eq 'and' or $k eq 'or' or $k eq 'not' or $k eq 'in') {
        return ('(' . _compile_bool($expr, $rel, $cols, $bind) . ')', 'boolean');
    }

    die "query error: cannot use this expression here\n";
}

# Turn a node-typed expression into text for string concatenation.
sub _as_text {
    my ($expr, $sql, $type, $rel, $cols, $bind) = @_;
    return $sql unless $type eq 'node';
    return "(SELECT COALESCE(n.value, n.name, '') FROM nodes n WHERE n.id = $sql)";
}

sub _compile_function {
    my ($expr, $rel, $cols, $bind) = @_;
    my $name = $expr->{name};
    my @args = @{ $expr->{args} };

    my $arg = sub {
        my ($i) = @_;
        die "'$name' expects at least " . ($i + 1) . " argument(s)\n"
            unless defined $args[$i];
        return _compile_value($args[$i], $rel, $cols, $bind);
    };

    if ($name eq 'text' or $name eq 'file' or $name eq 'line' or $name eq 'col') {
        my ($sql, $type) = $arg->(0);
        die "'$name' expects a source location expression\n" unless $type eq 'node';
        if ($name eq 'text') {
            return ("(SELECT COALESCE(n.value, n.name, '') FROM nodes n WHERE n.id = $sql)",
                'string');
        }
        if ($name eq 'file') {
            return ("(SELECT f.path FROM nodes n JOIN files f ON f.id = n.file WHERE n.id = $sql)",
                'string');
        }
        if ($name eq 'line') {
            return ("(SELECT n.line FROM nodes n WHERE n.id = $sql)", 'number');
        }
        return ("(SELECT n.col FROM nodes n WHERE n.id = $sql)", 'number');
    }

    if ($name eq 'matches' or $name eq 'contains'
        or $name eq 'startsWith' or $name eq 'endsWith') {
        my ($l, $lt) = $arg->(0);
        my ($r, $rt) = $arg->(1);
        $l = _scalar_text($l, $lt);
        my $fn = {
            matches    => 'q4p_matches',
            contains   => 'q4p_contains',
            startsWith => 'q4p_startsWith',
            endsWith   => 'q4p_endsWith',
        }->{$name};
        return ("$fn($l, $r)", 'boolean');
    }

    if ($name eq 'lower' or $name eq 'upper' or $name eq 'length') {
        my ($l, $lt) = $arg->(0);
        $l = _scalar_text($l, $lt);
        return ("lower($l)", 'string')   if $name eq 'lower';
        return ("upper($l)", 'string')   if $name eq 'upper';
        return ("length($l)", 'number');
    }

    if ($name eq 'flowsTo') {
        my ($l, $lt) = $arg->(0);
        my ($r, $rt) = $arg->(1);
        die "'flowsTo' expects two source locations\n"
            unless $lt eq 'node' && $rt eq 'node';
        return ("EXISTS (SELECT 1 FROM taint_flows tf WHERE tf.source_node = $l AND tf.sink_node = $r)",
            'boolean');
    }

    die "unknown function '$name'\n";
}

sub _scalar_text {
    my ($sql, $type) = @_;
    return $sql unless $type eq 'node';
    return "(SELECT COALESCE(n.value, n.name, '') FROM nodes n WHERE n.id = $sql)";
}

sub _label {
    my ($expr) = @_;
    my $k = $expr->{k};
    return $expr->{v} if $k eq 'num';
    return 'text' if $k eq 'str';
    return $expr->{name} if $k eq 'var';
    return $expr->{var} . '.' . $expr->{name} if $k eq 'attr';
    return $expr->{name} . '(...)' if $k eq 'func';
    return $expr->{op} if $k eq 'cmp';
    return 'message' if $k eq 'concat' or $k eq 'sub';
    return 'expression';
}

1;
