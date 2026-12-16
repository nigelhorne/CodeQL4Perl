package CodeQL4Perl::Extractor;

# The extractor: reads Perl source with PPI and writes relational facts into a
# CodeQL4Perl database.
#
#   files, nodes            syntax tree and scopes
#   variables, var_decls    what each variable is and where it is declared
#   var_accesses            every read/write of a variable, with subscript chain
#   assignments             variable <- expression, with the expression's
#                           referenced variables, nested calls and provenance
#   calls, call_args        every call with argument regions (position, text,
#                           referenced variables, nested calls)
#   strings, interpolations string literals and the variables they interpolate
#   taint_sources           where untrusted input enters
#   taint_sinks             where untrusted input would be dangerous
#
# Everything downstream (query engine, taint analysis) works only from these
# facts, exactly like CodeQL's extractor/database split.

use strict;
use warnings;

use PPI;

use CodeQL4Perl::Interpolate;

our $VERSION = '1.0.0';
our $MAX_TEXT = 200;

# ---------------------------------------------------------------------------
# Knowledge tables
# ---------------------------------------------------------------------------

# Functions called without parentheses.  Perl's list operators and named
# unary operators; used to decide when a bareword is a call.
our %BUILTIN = map { $_ => 1 } qw(
    abs accept alarm atan2 bind binmode bless caller chdir chmod chomp chop chown
    chr chroot close closedir connect cos crypt dbmclose dbmopen defined delete die
    dump each endgrent endhostent endnetent endprotoent endpwent endservent eof eval
    evalbytes exec exists exit exp fc fcntl fileno flock fork format formline getc
    getgrent getgrgid getgrnam gethostbyaddr gethostbyname gethostent getlogin
    getnetbyaddr getnetbyname getnetent getpeername getpgrp getppid getpriority
    getprotobyname getprotobynumber getprotoent getpwent getpwnam getpwuid
    getservbyname getservbyport getservent getsockname getsockopt glob gmtime goto
    grep hex index int ioctl join keys kill last lc lcfirst length link listen local
    localtime lock log lstat map mkdir msgctl msgget msgrcv msgsnd my next no oct
    open opendir ord our pack pipe pop pos print printf prototype push quotemeta
    rand read readdir readline readlink readpipe recv redo ref rename require reset
    return reverse rewinddir rindex rmdir say scalar seek seekdir select semctl
    semget semop send setgrent sethostent setnetent setpgrp setpriority setprotoent
    setpwent setservent setsockopt shift shmctl shmget shmread shmwrite shutdown sin
    sleep socket socketpair sort splice split sprintf sqrt srand stat state study sub
    substr symlink syscall sysopen sysread sysseek system syswrite tell telldir tie
    tied time times truncate uc ucfirst umask undef unlink unpack unshift untie use
    utime values vec wait waitpid wantarray warn write
);

# Structural keywords are never function calls.
delete @BUILTIN{qw(
    sub use no my our local state return next last redo goto if unless else elsif
    while until for foreach given when default continue package
)};

# Functions that make their input safe for particular classes of sink.  Each
# value lists the taint kinds (see @SINKS) the function neutralises; '*' means
# every kind.  A sanitiser only protects the sinks it is meant for: quotemeta
# does nothing for a path, and an HTML escaper protects none of these sinks, so
# HTML escapers (encode_entities, escapeHTML, ...) are deliberately absent and
# are treated as ordinary pass-through calls.
our %SANITIZER = (
    quotemeta         => [qw(RegexInjection CommandInjection PathTraversal)],
    int               => ['*'],
    abs               => ['*'],
    looks_like_number => ['*'],
    basename          => ['PathTraversal'],
    uri_escape        => [qw(CommandInjection SqlInjection)],
    uri_escape_utf8   => [qw(CommandInjection SqlInjection)],
    quote             => ['SqlInjection'],
);

# The kinds a sanitising function protects, as a comma-separated string
# ('*' for all), or undef when the name is not a sanitiser.
sub sanitizer_kinds {
    my ($name) = @_;
    my $kinds = defined $name ? $SANITIZER{$name} : undef;
    return undef unless $kinds && @$kinds;
    return join ',', @$kinds;
}

# Union of comma-separated kind lists; '*' absorbs everything.
sub _kinds_union {
    my @kinds = grep { length } map { split /,/ } grep { defined } @_;
    return '' unless @kinds;
    return '*' if grep { $_ eq '*' } @kinds;
    my %seen;
    return join ',', sort grep { !$seen{$_}++ } @kinds;
}

# A sanitising call that wraps the whole region cleans it; one that is only
# part of the expression does not.  Both the function form and the method form
# (`quote($x)` and `$dbh->quote($x)`) are recorded, so the extracted facts
# agree with what the taint analysis reports.
sub _mark_sanitised_region {
    my ($self, $info, $name, $args, $next_i, $els, $invocant) = @_;
    my $kinds = sanitizer_kinds($name);
    return 0 unless defined $kinds && @$args == 1 && $next_i >= @$els;

    # A method call's receiver is part of the value, but any other variable
    # read before it means the region is an expression around the call, not
    # the call's value: `$prefix . $dbh->quote($x)` is not clean.
    if (defined $invocant) {
        for my $ref (@{ $info->{refs} || [] }) {
            next if defined $ref->{node} && $ref->{node} == $invocant;
            return 0;
        }
    }

    $info->{sanitized} = 1;
    $info->{sanitizes} = _kinds_union($info->{sanitizes}, $kinds);
    return 1;
}

# Whether a stored `sanitizes` value protects a sink of the given kind.  A
# flag with no kind list (a database written before kinds were recorded)
# protects every kind.
sub sanitizes_kind {
    my ($flag, $sanitizes, $kind) = @_;
    return 0 unless $flag;
    return 1 unless defined $sanitizes && length $sanitizes;
    for my $k (split /,/, $sanitizes) {
        return 1 if $k eq '*' || (defined $kind && $k eq $kind);
    }
    return 0;
}

# Functions whose result is made of their arguments: taint in an argument
# taints the result.  Anything not listed here is treated as a pass-through
# call as well (the conservative choice for interprocedural taint), so this
# list only documents the ones we know are pure string/number transforms.
our %PROPAGATOR = map { $_ => 1 } qw(
    chomp chop lc lcfirst uc ucfirst fc substr join split sprintf reverse
    scalar string trim strip trim_leading trim_trailing encode decode
    decode_json encode_json to_json from_json dumper map grep sort
);

# Sinks: [ function name, specification ].
#   args   => [positions] | 'all'
#   kind   => taint kind written to taint_sinks/taint_flows
#   method => 1 (only method calls), 0 (only plain calls), undef (both)
our @SINKS = (
    [ system  => { args => 'command', kind => 'CommandInjection' } ],
    [ exec    => { args => 'command', kind => 'CommandInjection' } ],
    [ readpipe => { args => [0], kind => 'CommandInjection' } ],
    [ qx      => { args => [0], kind => 'CommandInjection' } ],
    [ eval    => { args => [0], kind => 'CodeInjection' } ],
    [ do      => { args => [0], kind => 'CodeInjection', method => 0 } ],
    [ require => { args => [0], kind => 'CodeInjection', method => 0 } ],

    [ printf  => { args => [0], kind => 'FormatString' } ],
    [ sprintf => { args => [0], kind => 'FormatString' } ],

    [ qr      => { args => [0], kind => 'RegexInjection' } ],

    [ unlink  => { args => 'all', kind => 'PathTraversal' } ],
    # chmod MODE, LIST: the files are everything after the mode.
    [ chmod   => { args => 'rest', from => 1, kind => 'PathTraversal' } ],
    [ rename  => { args => 'all', kind => 'PathTraversal' } ],
    [ mkdir   => { args => [0], kind => 'PathTraversal' } ],
    [ rmdir   => { args => [0], kind => 'PathTraversal' } ],
    [ symlink => { args => [0], kind => 'PathTraversal' } ],
    [ opendir => { args => [1], kind => 'PathTraversal' } ],
    [ stat    => { args => [0], kind => 'PathTraversal' } ],
    [ lstat   => { args => [0], kind => 'PathTraversal' } ],
    # utime ATIME, MTIME, LIST: the files are everything after the two times.
    [ utime   => { args => 'rest', from => 2, kind => 'PathTraversal' } ],

    [ thaw     => { args => [0], kind => 'UnsafeDeserialization' } ],
    [ retrieve => { args => [0], kind => 'UnsafeDeserialization' } ],
    [ Load     => { args => [0], kind => 'UnsafeDeserialization' } ],
    [ LoadFile => { args => [0], kind => 'UnsafeDeserialization' } ],

    [ do       => { args => [0], kind => 'SqlInjection', method => 1 } ],
    [ prepare  => { args => [0], kind => 'SqlInjection', method => 1 } ],
    [ selectall_arrayref    => { args => [0], kind => 'SqlInjection', method => 1 } ],
    [ selectrow_arrayref    => { args => [0], kind => 'SqlInjection', method => 1 } ],
    [ selectall_hashref     => { args => [0], kind => 'SqlInjection', method => 1 } ],
    [ selectrow_hashref     => { args => [0], kind => 'SqlInjection', method => 1 } ],
    [ selectcol_arrayref    => { args => [0], kind => 'SqlInjection', method => 1 } ],
    [ selectall_array       => { args => [0], kind => 'SqlInjection', method => 1 } ],
    [ selectrow_array       => { args => [0], kind => 'SqlInjection', method => 1 } ],
    [ selectall_rows        => { args => [0], kind => 'SqlInjection', method => 1 } ],
    [ prepare_cached        => { args => [0], kind => 'SqlInjection', method => 1 } ],

);

# Functions that introduce untrusted input.
our %SOURCE_CALL = (
    param        => 'CGI/form parameter',
    getParam     => 'CGI/form parameter',
    Vars         => 'CGI parameter hash',
    query_parameters => 'request parameter',
    body_parameters  => 'request parameter',
    request_parameters => 'request parameter',
);

our %ASSIGN_OP = map { $_ => 1 } qw(.= ||= &&= //= += -= *= /= %= x= **= <<= >>= =);

# Taint kinds and the query id that reports them, for inline suppressions.
our %SINK_QUERY_ID = (
    CommandInjection      => 'perl/command-injection',
    CodeInjection         => 'perl/code-injection',
    SqlInjection          => 'perl/sql-injection',
    PathTraversal         => 'perl/path-traversal',
    FormatString          => 'perl/format-string',
    RegexInjection        => 'perl/regex-injection',
    UnsafeDeserialization => 'perl/unsafe-deserialization',
);

# ---------------------------------------------------------------------------
# Construction
# ---------------------------------------------------------------------------

sub new {
    my ($class, %arg) = @_;
    my $self = bless {
        db      => $arg{db},
        log     => [],
        counts  => {},
        pkg     => 'main',
        file_id => undef,
        path    => '',
    }, $class;
    return $self;
}

sub log_messages { $_[0]->{log} }

sub _log {
    my ($self, $msg) = @_;
    push @{ $self->{log} }, $msg;
    return;
}

# ---------------------------------------------------------------------------
# File handling
# ---------------------------------------------------------------------------

sub extract_tree {
    my ($self, $root, @paths) = @_;

    for my $path (@paths) {
        my $text = _slurp($path);
        unless (defined $text) {
            $self->_log("skipped unreadable file: $path");
            next;
        }
        my $rel = _relative($path, $root);
        $self->extract_source($rel, $text);
    }

    $self->_finish;
    return 1;
}

sub extract_file {
    my ($self, $path, $relpath) = @_;
    my $text = _slurp($path);
    return 0 unless defined $text;
    $self->extract_source($relpath // $path, $text);
    return 1;
}

sub extract_source {
    my ($self, $relpath, $text) = @_;

    my $doc = PPI::Document->new(\$text);
    unless ($doc) {
        $self->_log("parse failure: $relpath");
        $self->{counts}{parse_failures}++;
        return 0;
    }
    $doc->index_locations;

    # Constant patterns this file names, so `$x =~ $RE` is the same check as
    # `$x =~ qr/.../`.
    $self->{const_patterns}  = _constant_patterns($doc);
    $self->{pattern_by_vid} = {};

    my $db = $self->{db};
    my $file_id = $db->file_id($relpath);
    my $lines = ($text =~ tr/\n//) + 1;
    $db->do('UPDATE files SET lines = ?, bytes = ? WHERE id = ?',
        $lines, length($text), $file_id);

    $self->{file_id} = $file_id;
    $self->{path}    = $relpath;
    $self->{text}    = $text;
    $self->{pkg}     = 'main';
    $self->{suppressions} = _parse_suppressions($doc, $text);
    $self->_record_suppressions($file_id);
    $self->{counts}{files}++;
    $self->{counts}{lines} += $lines;

    my $root = $self->_node('File', undef,
        parent => undef, name => $relpath, line => 1, col => 1);

    my $ctx = { sub => undef, pkg => 'main', file => $file_id };

    # Lexical scopes: the file itself, then one frame per `my`-bearing block.
    # A variable resolves to the innermost scope that declares it.
    $self->{scopes} = [];
    $self->_push_scope($root, is_file => 1);

    for my $stmt ($doc->schildren) {
        next unless $stmt->isa('PPI::Statement');
        $self->_visit_statement($stmt, $root, $ctx);
    }

    return 1;
}

# ---------------------------------------------------------------------------
# Node helpers
# ---------------------------------------------------------------------------

sub _node {
    my ($self, $kind, $el, %extra) = @_;

    my ($line, $col, $end_line, $end_col);
    if ($el) {
        ($line, $col) = _line_col($el);
        my $content = eval { $el->content } // '';
        my $newlines = ($content =~ tr/\n//);
        if (defined $line) {
            $end_line = $line + $newlines;
            $end_col = $newlines
                ? length($content) - rindex($content, "\n")
                : $col + length($content);
        }
    }
    $line = $extra{line} if defined $extra{line};
    $col  = $extra{col}  if defined $extra{col};

    my $id = $self->{db}->insert('nodes', {
        parent   => $extra{parent},
        kind     => $kind,
        name     => $extra{name},
        value    => $extra{value},
        file     => $self->{file_id},
        line     => $line,
        col      => $col,
        end_line => $end_line,
        end_col  => $end_col,
    });
    $self->{counts}{nodes}++;
    return $id;
}

sub _text {
    my ($self, $el) = @_;
    return '' unless defined $el;
    my $t = eval { $el->content };
    return '' unless defined $t;
    $t =~ s/\s+/ /g;
    $t =~ s/^\s+//;
    $t =~ s/\s+$//;
    return length($t) > $MAX_TEXT ? substr($t, 0, $MAX_TEXT) . '...' : $t;
}

sub _region_text {
    my ($self, $els) = @_;
    my $t = join(' ', map { $self->_text($_) } @$els);
    return length($t) > $MAX_TEXT ? substr($t, 0, $MAX_TEXT) . '...' : $t;
}

sub _line_col {
    my ($el) = @_;
    my $line = eval { $el->line_number };
    my $col  = eval { $el->column_number };
    return ($line, $col);
}

# ---------------------------------------------------------------------------
# Statements
# ---------------------------------------------------------------------------

sub _visit_statement {
    my ($self, $stmt, $parent, $ctx) = @_;

    if ($stmt->isa('PPI::Statement::Package')) {
        return $self->_visit_package($stmt, $parent, $ctx);
    }
    if ($stmt->isa('PPI::Statement::Include')) {
        return $self->_visit_include($stmt, $parent, $ctx);
    }
    if ($stmt->isa('PPI::Statement::Sub')) {
        return $self->_visit_sub($stmt, $parent, $ctx);
    }
    if ($stmt->isa('PPI::Statement::Variable')) {
        return $self->_visit_declaration($stmt, $parent, $ctx);
    }
    if ($stmt->isa('PPI::Statement::Compound')) {
        return $self->_visit_compound($stmt, $parent, $ctx);
    }
    if ($stmt->isa('PPI::Statement::Scheduled')) {
        return $self->_visit_scheduled($stmt, $parent, $ctx);
    }
    if ($stmt->isa('PPI::Statement::Break')) {
        return $self->_visit_break($stmt, $parent, $ctx);
    }
    if ($stmt->isa('PPI::Statement::Data')
        or $stmt->isa('PPI::Statement::End')
        or $stmt->isa('PPI::Statement::Null')) {
        return 0;
    }

    my @els = $stmt->schildren;
    return 0 unless @els;

    my $snode = $self->_node('Statement', $stmt, parent => $parent,
        value => $self->_text($stmt));

    # `Readonly my $RE => qr/.../` (also `Readonly::Scalar`) declares a
    # lexical and gives it the pattern, so its matches use the pattern of this
    # scope, like a plain `my` one.
    if (my $readonly = _readonly_declaration(\@els)) {
        return $self->_visit_readonly($readonly, $stmt, $snode, $ctx);
    }

    if (my $op_index = _find_assign_op(\@els)) {
        return $self->_assignment(\@els, $op_index, $snode, $ctx);
    }

    $self->_region(\@els, $snode, $ctx);
    return 1;
}

sub _visit_package {
    my ($self, $stmt, $parent, $ctx) = @_;
    my $name = $stmt->namespace || 'main';
    my $node = $self->_node('Package', $stmt, parent => $parent,
        name => $name, value => "package $name");
    my ($line) = _line_col($stmt);
    $self->{db}->insert('packages', {
        name => $name, file => $self->{file_id}, line => $line, node => $node,
    });

    my @blocks = grep { $_->isa('PPI::Structure::Block') } $stmt->children;
    my $saved_pkg = $self->{pkg};
    my $saved_ctx = $ctx->{pkg};
    $self->{pkg} = $name;
    $ctx->{pkg}  = $name;

    # `package Foo { ... }` scopes the package to its block: extract the body
    # under Foo, then restore the enclosing package.
    for my $block (@blocks) {
        my $bnode = $self->_node('Block', $block, parent => $node);
        $self->_visit_block($block, $bnode, $ctx);
    }
    if (@blocks) {
        $self->{pkg} = $saved_pkg;
        $ctx->{pkg}  = $saved_ctx;
    }
    return 1;
}

sub _visit_include {
    my ($self, $stmt, $parent, $ctx) = @_;
    my $type    = $stmt->type || 'use';
    my $module  = $stmt->module;
    my $version = $stmt->version;
    my $node = $self->_node('Include', $stmt, parent => $parent,
        name => $module, value => $self->_text($stmt));
    my ($line) = _line_col($stmt);
    $self->{db}->insert('includes', {
        file => $self->{file_id}, line => $line, type => $type,
        module => $module, version => $version, node => $node,
    });
    $self->{counts}{includes}++;

    # use lib '...' and require of a literal path are still code origins.
    if (defined $module && $module eq 'lib') {
        my @els = grep { !$_->isa('PPI::Statement') } $stmt->schildren;
        $self->_region(\@els, $node, $ctx);
    }

    # `use Left qw(run)` imports Left::run into this package: record the names so
    # a call to an unqualified run() can be resolved to the other module.
    if ($type eq 'use' && defined $module && length $module && $module ne 'lib') {
        for my $name ($self->_import_names($stmt)) {
            $self->{db}->insert('imports', {
                file    => $self->{file_id},
                package => $self->{pkg},
                line    => $line,
                module  => $module,
                name    => $name,
                node    => $node,
            });
        }
    }
    return 1;
}

# Names taken from a use statement's import list: qw(...) words and quoted
# identifiers. Tags (':all') and version numbers are ignored.
sub _import_names {
    my ($self, $stmt) = @_;
    my @names;

    for my $el ($stmt->schildren) {
        if ($el->isa('PPI::Token::QuoteLike::Words')) {
            my @words = eval { $el->literal };
            push @names, grep { /^[A-Za-z_]\w*$/ } @words;
        }
        elsif ($el->isa('PPI::Token::Quote')) {
            my $word = eval { $el->string };
            push @names, $word if defined $word && $word =~ /^[A-Za-z_]\w*$/;
        }
        elsif ($el->isa('PPI::Node')) {
            push @names, $self->_quoted_import_names($el);
        }
    }
    return @names;
}

sub _quoted_import_names {
    my ($self, $node) = @_;
    my @names;
    for my $el ($node->schildren) {
        if ($el->isa('PPI::Token::Quote')) {
            my $word = eval { $el->string };
            push @names, $word if defined $word && $word =~ /^[A-Za-z_]\w*$/;
        }
        elsif ($el->isa('PPI::Node')) {
            push @names, $self->_quoted_import_names($el);
        }
    }
    return @names;
}

# my/our/local/state declarations, with or without an initialiser.
sub _visit_declaration {
    my ($self, $stmt, $parent, $ctx) = @_;

    my @els = $stmt->schildren;
    return 0 unless @els;

    my $type = eval { $stmt->type } || 'my';
    my $snode = $self->_node('Declaration', $stmt, parent => $parent,
        name => $type, value => $self->_text($stmt));

    my @vars = eval { $stmt->symbols };
    my @declared;
    for my $sym (@vars) {
        my ($vnode, $vid) = $self->_declare_var($sym, $type, $snode, $ctx);
        push @declared, {
            name => $sym->content, node => $vnode, var => $vid, sym => $sym,
        };
    }

    # `my ($a, $b);` declares without assigning.  A loop header such as
    # `for my $x (@list)` is a compound statement in PPI, not a declaration,
    # and is handled in _visit_compound().
    return 1 unless defined _find_assign_op(\@els);

    my $op_index = _find_assign_op(\@els);
    my $op = $els[$op_index]->content;
    my @rhs = @els[$op_index + 1 .. $#els];
    my $rhs = $self->_region(\@rhs, $snode, $ctx);

    # `my $RE = qr/.../`: later matches on this variable are constant patterns.
    my @value = _significant(@rhs);
    $self->_remember_pattern($declared[0]{name}, $value[0])
        if @declared == 1 && @value == 1;

    if (@declared && _is_magic_underscore(\@rhs)) {
        # my ($a, $b) = @_; each variable receives one argument.
        return 1;
    }

    for my $d (@declared) {
        $self->_record_assignment($d, $rhs, $op, $snode, $ctx);
    }
    return 1;
}

# `Readonly my $RE => qr/.../` is not a PPI declaration: it is a plain
# statement that names `Readonly`, then `my`, the variable and `=>`.  The
# qualified spelling `Readonly::Scalar` arrives as one word token.  Returns the
# declaration parts, or undef for any other statement.
sub _readonly_declaration {
    my ($els) = @_;
    my @real = _significant(@$els);
    return undef unless @real == 5;
    return undef unless $real[0]->isa('PPI::Token::Word')
        && $real[0]->content =~ /^Readonly(?:::\w+)?$/;
    return undef unless $real[1]->isa('PPI::Token::Word')
        && ($real[1]->content eq 'my' || $real[1]->content eq 'state');
    return undef unless $real[2]->isa('PPI::Token::Symbol');
    return undef unless $real[3]->isa('PPI::Token::Operator')
        && $real[3]->content eq '=>';
    return {
        type    => $real[1]->content,
        sym     => $real[2],
        pattern => $real[4],
    };
}

# A `Readonly` declaration assigns its pattern, so record it like `my $RE =
# qr/.../`: one lexical, one assignment, and the pattern keyed by that lexical.
sub _visit_readonly {
    my ($self, $decl, $stmt, $parent, $ctx) = @_;

    my $snode = $self->_node('Declaration', $stmt, parent => $parent,
        name => 'readonly', value => $self->_text($stmt));
    my ($vnode, $vid) = $self->_declare_var($decl->{sym}, $decl->{type},
        $snode, $ctx);

    my $rhs = $self->_region([ $decl->{pattern} ], $snode, $ctx);
    $self->_record_assignment({
        name => $decl->{sym}->content, node => $vnode, var => $vid,
        sym => $decl->{sym},
    }, $rhs, '=>', $snode, $ctx) if defined $vid;

    my $body = _literal_pattern($decl->{pattern});
    $self->{pattern_by_vid}{$vid} = $body
        if defined $vid && defined $body;
    return 1;
}

sub _is_magic_underscore {
    my ($els) = @_;
    my @real = _significant(grep { !$_->isa('PPI::Statement::Expression') } @$els);
    if (@real == 1 && $real[0]->isa('PPI::Statement::Expression')) {
        @real = _significant($real[0]->schildren);
    }
    return 0 unless @real == 1;
    my $el = $real[0];
    return ($el->isa('PPI::Token::Magic') && $el->content eq '@_') ? 1 : 0;
}

sub _declare_var {
    my ($self, $sym, $type, $parent, $ctx, %opt) = @_;

    my $name = eval { $sym->content } // '';
    my ($line, $col) = _line_col($sym);

    my $vid;
    if ($type eq 'my' or $type eq 'state') {
        $vid = $self->_declare_lexical($name, $line);
    }
    else {
        # `our` and `local` name a package variable, which lives at file
        # scope; `our` also makes the name visible through the current block.
        $vid = $self->_vid($name, line => $line, package_only => 1);
        $self->{scope}{vars}{$name} =
            { var => $vid, line => $line, pkg => $self->{pkg} }
            if $type eq 'our';
    }

    my $vnode = $self->_node('Variable', $sym, parent => $parent,
        name => $name, value => $name, line => $line, col => $col);
    $self->_var_access($vid, $vnode, $sym, $ctx, '', 'write', $line, $col);
    $self->{db}->insert('var_decls', {
        var => $vid, decl_kind => $opt{decl_kind} // $type, sub => $ctx->{sub},
        file => $self->{file_id}, line => $line, node => $vnode,
    });
    return ($vnode, $vid);
}

# ---------------------------------------------------------------------------
# Lexical scopes
# ---------------------------------------------------------------------------

sub _push_scope {
    my ($self, $node, %opt) = @_;
    push @{ $self->{scopes} }, {
        node    => $node,
        is_file => $opt{is_file} ? 1 : 0,
        vars    => {},
    };
    $self->{scope} = $self->{scopes}[-1];
    return $self->{scope};
}

sub _pop_scope {
    my ($self) = @_;
    pop @{ $self->{scopes} };
    $self->{scope} = $self->{scopes}[-1];
    return 1;
}

# Declare a fresh variable in the innermost lexical scope.
sub _declare_lexical {
    my ($self, $name, $line) = @_;
    my $scope = $self->{scope} or return undef;
    my $vid = $self->{db}->declare_variable($name,
        file    => $self->{file_id},
        package => $self->{pkg},
        scope   => $scope->{node},
        kind    => 'lexical');
    $scope->{vars}{$name} = { var => $vid, line => $line };
    return $vid;
}

sub _record_assignment {
    my ($self, $decl, $rhs, $op, $snode, $ctx) = @_;

    my ($line) = _line_col($decl->{sym});
    my $id = $self->{db}->insert('assignments', {
        var        => $decl->{var},
        lhs_node   => $decl->{node},
        # The subscript chain assigned ($h{k} -> '{k}'): taint follows the
        # slot, not the whole container.
        lhs_handle => defined $decl->{handle} ? $decl->{handle} : '',
        rhs_node   => $rhs->{node},
        value      => $rhs->{value} // $rhs->{node},
        op         => $op,
        sub        => $ctx->{sub},
        file       => $self->{file_id},
        line       => $line,
        statement  => $snode,
        sanitized  => $rhs->{sanitized} ? 1 : 0,
        sanitizes  => $rhs->{sanitized} ? $rhs->{sanitizes} : undef,
        source     => $rhs->{source},
        nested_calls => join(',', @{ $rhs->{calls} }),
    });
    my $refs = $rhs->{refs};
    # Compound assignment reads the old value as well: `$x .= $y` reads $x,
    # while `$x = $y` replaces it.  ('for' and 'getoptions' are neither.)
    $refs = [ @$refs, { var => $decl->{var}, node => $decl->{node}, kind => 'variable' } ]
        if $op ne '=' && $op =~ /=$/;
    $self->_refs('assignment', $id, $refs);
    $self->_mark_assignment_calls($id, $decl->{var}, $rhs->{calls});
    $self->{counts}{assignments}++;
    return $id;
}

sub _visit_break {
    my ($self, $stmt, $parent, $ctx) = @_;

    my @els = $stmt->schildren;
    my $word = @els ? $els[0]->content : '';
    return 0 unless $word eq 'return';

    my $node = $self->_node('Return', $stmt, parent => $parent,
        value => $self->_text($stmt));
    my ($line) = _line_col($stmt);
    my @expr = @els[1 .. $#els];
    # `return $x if $cond` returns $x: the statement modifier and the
    # condition after it are a guard, not part of the value, so taint in the
    # condition does not leave the sub through the return.  The guard is still
    # walked, so a call or a sink inside it stays in the facts.
    my @guard;
    for my $i (0 .. $#expr) {
        my $content = $expr[$i]->content;
        next unless defined $content
            && $content =~ /\A(?:if|unless|while|until|for|foreach)\z/;
        @guard = @expr[ $i + 1 .. $#expr ];
        splice @expr, $i;
        last;
    }
    $self->_region(\@guard, $node, $ctx) if @guard;
    my $region = @expr ? $self->_region(\@expr, $node, $ctx) : undef;

    my $id = $self->{db}->insert('returns', {
        sub   => $ctx->{sub},
        node  => $node,
        expr  => $region ? $region->{node} : undef,
        file  => $self->{file_id},
        line  => $line,
        sanitized => $region ? ($region->{sanitized} ? 1 : 0) : 0,
        sanitizes => $region && $region->{sanitized} ? $region->{sanitizes} : undef,
        source => $region ? $region->{source} : undef,
        nested_calls => $region ? join(',', @{ $region->{calls} }) : '',
    });
    $self->_refs('return', $id, $region->{refs}) if $region;
    $self->{counts}{returns}++;
    return 1;
}

sub _visit_compound {
    my ($self, $stmt, $parent, $ctx) = @_;
    my $type = eval { $stmt->type } || 'if';
    my $node = $self->_node('Compound', $stmt, parent => $parent,
        name => $type, value => $self->_text($stmt));

    my $is_loop = ($type eq 'for' || $type eq 'foreach');
    $self->_push_scope($node) if $is_loop;
    $self->_visit_loop_header($stmt, $node, $ctx) if $is_loop;

    for my $child ($stmt->schildren) {
        my $cls = ref $child;
        if ($child->isa('PPI::Structure::Condition')) {
            $self->_region([ $child->schildren ], $node, $ctx);
        }
        elsif ($child->isa('PPI::Structure::For')) {
            # C-style `for (my $i = 0; $i < 10; $i++)`: the header is ordinary
            # statements.
            for my $inner (grep { $_->isa('PPI::Statement') } $child->schildren) {
                $self->_visit_statement($inner, $node, $ctx);
            }
        }
        elsif ($child->isa('PPI::Structure::Block')) {
            my $bnode = $self->_node('Block', $child, parent => $node);
            $self->_visit_block($child, $bnode, $ctx);
        }
        elsif ($child->isa('PPI::Statement')) {
            $self->_visit_statement($child, $node, $ctx);
        }
    }

    $self->_pop_scope if $is_loop;
    return 1;
}

# `for my $x (@list)` puts the declaration in the compound's header: PPI gives
# the `my`, the symbol and the list as children of the compound, not as a
# declaration statement.  Declare the loop variable and assign it the list, so
# a loop over tainted values taints the loop variable.
sub _visit_loop_header {
    my ($self, $stmt, $node, $ctx) = @_;

    my @kids = $stmt->schildren;
    my ($list_index) = grep { $kids[$_]->isa('PPI::Structure::List') } 0 .. $#kids;
    return 0 unless defined $list_index;

    my ($decl_index) = grep {
        $kids[$_]->isa('PPI::Token::Word')
            && $kids[$_]->content =~ /^(?:my|our|state|local)$/
    } grep { $_ < $list_index } 0 .. $#kids;
    return 0 unless defined $decl_index;

    my $decl = $kids[$decl_index]->content;
    my @syms = grep {
        $_->isa('PPI::Token::Symbol') && $_->content =~ /^[\$\@]/
    } @kids[ $decl_index + 1 .. $list_index - 1 ];
    return 0 unless @syms;

    # Pass the list structure itself: _region() does not descend into a bare
    # PPI::Statement, and the list's children are wrapped in one.
    my $rhs = $self->_region([ $kids[$list_index] ], $node, $ctx);
    for my $sym (@syms) {
        my ($vnode, $vid) = $self->_declare_var($sym, $decl, $node, $ctx);
        $self->_record_assignment(
            { name => $sym->content, node => $vnode, var => $vid, sym => $sym },
            $rhs, 'for', $node, $ctx);
    }
    return 1;
}

sub _visit_scheduled {
    my ($self, $stmt, $parent, $ctx) = @_;
    my $node = $self->_node('Scheduled', $stmt, parent => $parent,
        value => $self->_text($stmt));
    for my $child ($stmt->schildren) {
        next unless $child->isa('PPI::Structure::Block');
        my $bnode = $self->_node('Block', $child, parent => $node);
        $self->_visit_block($child, $bnode, $ctx);
    }
    return 1;
}

sub _visit_block {
    my ($self, $block, $parent, $ctx, %opt) = @_;
    my @stmts = grep { $_->isa('PPI::Statement') } $block->schildren;
    my $skip = $opt{skip} || 0;

    # Every block is a lexical scope; `no_scope` is used by sub bodies, whose
    # scope is opened before the parameters are extracted.
    my $own_scope = !$opt{no_scope};
    $self->_push_scope($parent) if $own_scope;

    for my $i ($skip .. $#stmts) {
        $self->_visit_statement($stmts[$i], $parent, $ctx);
    }

    $self->_pop_scope if $own_scope;
    return scalar @stmts;
}

# ---------------------------------------------------------------------------
# Subroutines
# ---------------------------------------------------------------------------

sub _visit_sub {
    my ($self, $stmt, $parent, $ctx) = @_;

    my $name = eval { $stmt->name };
    my $pkg  = $self->{pkg};
    my $proto = eval { $stmt->prototype };
    my ($line, $col) = _line_col($stmt);

    my $node = $self->_node($name ? 'Sub' : 'AnonymousSub', $stmt,
        parent => $parent,
        name   => (defined $name && length $name) ? $name : '<anonymous>',
        value  => (defined $name && length $name) ? "sub $name" : 'sub { ... }');

    my $sub_id = $self->{db}->insert('subs', {
        name      => (defined $name && length $name) ? $name : '',
        package   => $pkg,
        file      => $self->{file_id},
        line      => $line,
        col       => $col,
        node      => $node,
        prototype => $proto,
        anonymous => (defined $name && length $name) ? 0 : 1,
        is_method => 0,
        nparams   => 0,
    });
    $self->{counts}{subs}++;

    my $block = eval { $stmt->block };
    my $body = $self->_node('Block', $block, parent => $node);

    my $subctx = { %$ctx, sub => $sub_id, pkg => $pkg };

    my ($nparams, $consumed, $is_method) = (0, 0, 0);
    if ($block) {
        $self->_push_scope($body);
        ($nparams, $consumed, $is_method) =
            $self->_extract_params($block, $sub_id, $subctx);
        $self->_visit_block($block, $body, $subctx,
            skip => $consumed, no_scope => 1);
        $self->_pop_scope;
    }

    $self->{db}->do(
        'UPDATE subs SET nparams = ?, is_method = ?, body = ? WHERE id = ?',
        $nparams, $is_method, $body, $sub_id);

    return 1;
}

# Recognise ($a, $b) = @_ and repeated $x = shift at the top of a sub body.
sub _extract_params {
    my ($self, $block, $sub_id, $ctx) = @_;

    my @stmts = grep { $_->isa('PPI::Statement') } $block->schildren;
    return (0, 0, 0) unless @stmts;

    my $first = $stmts[0];
    if ($first->isa('PPI::Statement::Variable') && (eval { $first->type } // '') eq 'my') {
        my @els = $first->schildren;
        my $op = _find_assign_op(\@els);
        if (defined $op) {
            my @rhs = @els[$op + 1 .. $#els];
            if (_is_magic_underscore(\@rhs)) {
                my @vars = eval { $first->symbols };
                my $pos = 0;
                for my $sym (@vars) {
                    my $vname = $sym->content;
                    my ($vnode, $vid) = $self->_declare_var(
                        $sym, 'my', $sub_id, $ctx, decl_kind => 'param');
                    my ($line) = _line_col($sym);
                    $self->{db}->insert('params', {
                        sub => $sub_id, var => $vid, name => $vname,
                        position => $pos, node => $vnode, line => $line,
                    });
                    $pos++;
                }
                my $method = ($vars[0] && $vars[0]->content =~ /^\$(?:self|class)$/) ? 1 : 0;
                return (scalar @vars, 1, $method);
            }
        }
    }

    # my $self = shift; my $x = shift;
    my ($pos, $count) = (-1, 0);
    for my $s (@stmts) {
        last unless $s->isa('PPI::Statement::Variable');
        my @els = $s->schildren;
        my $op = _find_assign_op(\@els);
        last unless defined $op;
        my @rhs = _significant(@els[$op + 1 .. $#els]);
        my $rhs_text = join(' ', map { $self->_text($_) } @rhs);
        last unless $rhs_text =~ /^shift(?:\s*\@_)?$/;
        my @vars = eval { $s->symbols };
        last unless @vars == 1;
        my $sym = $vars[0];
        my $vname = $sym->content;
        my ($vnode, $vid) = $self->_declare_var(
            $sym, 'my', $sub_id, $ctx, decl_kind => 'param');
        my ($line) = _line_col($sym);
        $self->{db}->insert('params', {
            sub => $sub_id, var => $vid, name => $vname,
            position => $pos < 0 ? 0 : $pos, node => $vnode, line => $line,
        });
        $pos = $pos < 0 ? 1 : $pos + 1;
        $count++;
    }
    if ($count) {
        my @firstvars = $stmts[0]->symbols;
        my $method = ($firstvars[0] && $firstvars[0]->content =~ /^\$(?:self|class)$/) ? 1 : 0;
        return ($count, $count, $method);
    }

    return (0, 0, 0);
}

# ---------------------------------------------------------------------------
# Assignments in plain statements: $x = ..., $h{k} .= ...
# ---------------------------------------------------------------------------

sub _assignment {
    my ($self, $els, $op_index, $snode, $ctx) = @_;

    my $op = $els->[$op_index]->content;
    my @lhs = @$els[0 .. $op_index - 1];
    my @rhs = @$els[$op_index + 1 .. $#$els];
    return 0 unless @lhs;

    my $rhs = $self->_region(\@rhs, $snode, $ctx);

    # The left-hand side may be a list, a slice, or a single variable
    # (possibly with a subscript chain).
    my @declared;
    my $i = 0;
    while ($i < @lhs) {
        my $el = $lhs[$i];
        if ($el->isa('PPI::Token::Symbol')) {
            my ($handle, $next) = $self->_consume_chain(\@lhs, $i, $snode, $ctx);
            my ($vnode, $vid) = $self->_var_ref($el, $snode, $ctx, $handle, 'write');
            push @declared, {
                name => $el->content, node => $vnode, var => $vid, sym => $el,
                handle => $handle,
            };
            $i = $next;
            next;
        }
        if ($el->isa('PPI::Structure::List')) {
            my @inner = $self->_structure_elements($el);
            my @sub = $self->_assignment(\@inner, _find_assign_op(\@inner), $snode, $ctx)
                if _find_assign_op(\@inner);
            $i++;
            next;
        }
        $i++;
    }

    for my $d (@declared) {
        next unless defined $d->{var};
        $self->_record_assignment($d, $rhs, $op, $snode, $ctx);
    }

    # `$RE = qr/.../` makes later matches on that variable constant patterns.
    my @value = _significant(@rhs);
    if (@value == 1) {
        for my $d (@declared) {
            next if defined $d->{handle} && length $d->{handle};
            $self->_remember_pattern($d->{name}, $value[0]);
        }
    }
    return 1;
}

# ---------------------------------------------------------------------------
# Expressions
# ---------------------------------------------------------------------------

# Walk a list of expression elements, recording variables, calls, literals and
# string interpolations.  Returns the variables referenced, the calls made,
# whether the whole region is a source or has been sanitised.
sub _significant {
    return grep {
        !$_->isa('PPI::Token::Whitespace')
            && !$_->isa('PPI::Token::Comment')
            && !$_->isa('PPI::Token::Pod')
            && !($_->isa('PPI::Token::Structure') && $_->content eq ';')
    } @_;
}

# True when the element at $i is the block of an anonymous sub, whose body
# shifts @_, not @ARGV: `sub { ... }`, `sub name { ... }` or `sub ($$) { ... }`.
sub _is_sub_block {
    my ($els, $i) = @_;
    my $j = $i - 1;
    return 0 if $j < 0;
    # A prototype or an attribute follows only `sub`, so either one marks a
    # sub body on its own; PPI can leave the word itself out of the slice.  An
    # attribute arrives as `: name`, an operator then an attribute token.
    while ($j >= 0) {
        my $el = $els->[$j];
        return 1 if $el->isa('PPI::Token::Prototype');
        $j--, next if $el->isa('PPI::Token::Attribute');
        $j--, next if $el->isa('PPI::Token::Operator') && $el->content eq ':';
        last;
    }
    return 0 if $j < 0;
    $j-- if $els->[$j]->isa('PPI::Token::Word') && $els->[$j]->content ne 'sub';
    return ($j >= 0 && $els->[$j]->isa('PPI::Token::Word')
        && $els->[$j]->content eq 'sub') ? 1 : 0;
}

sub _region {
    my ($self, $elements, $parent, $ctx) = @_;

    my @els = _significant(@$elements);

    my $info = {
        node => undef, value => undef, refs => [], calls => [], source => undef,
        sanitized => 0, text => '',
    };
    return $info unless @els;

    $info->{text} = $self->_region_text(\@els);
    my $node = $self->_node('Expression', $els[0], parent => $parent,
        value => $info->{text});
    $info->{node} = $node;

    my $i = 0;
    my ($prev, $prev_node) = (undef, undef);
    # The expression to the left of `->`, so a method call records its
    # invocant rather than the arrow operator.
    my $invocant_node;

    while ($i < @els) {
        my $el = $els[$i];
        my $cls = ref $el;

        if ($el->isa('PPI::Token::Word')) {
            my $w = $el->content;
            my $after_arrow = $prev
                && $prev->isa('PPI::Token::Operator')
                && $prev->content eq '->';
            my $after_decl = $prev
                && $prev->isa('PPI::Token::Word')
                && $prev->content =~ /^(?:sub|use|no|package|require)$/;

            if ($after_arrow) {
                my ($args, $next_i) = $self->_collect_args(\@els, $i + 1);
                my ($name, $ns) = $self->_split_name($w);

                # `Package->method` names its class in the code: the bareword
                # left of the arrow is the call's namespace, so it resolves
                # without falling back to a bare name match.
                if (!defined $ns && $i >= 2) {
                    my $before = $els[ $i - 2 ];
                    if ($before->isa('PPI::Token::Word')
                        && $before->content =~ /^[A-Za-z_]\w*(?:::\w+)*$/) {
                        $ns = $before->content;
                    }
                }
                my ($cid, $cnode) = $self->_record_call(
                    name      => $name,
                    namespace => $ns,
                    is_method => 1,
                    invocant  => $invocant_node,
                    args      => $args,
                    parent    => $node,
                    el        => $el,
                    ctx       => $ctx,
                );
                push @{ $info->{calls} }, $cid;
                $info->{value} //= $cnode;
                $self->_source_for_call($cid, $cnode, $name, $prev, $ctx);
                $self->_sinks_for_call($cid, $cnode, $name, 1, $args, $ctx);
                $self->_mark_sanitised_region($info, $name, $args, $next_i, \@els,
                    $invocant_node);
                $invocant_node = undef;
                $i = $next_i;
                ($prev, $prev_node) = ($el, $cnode);
                next;
            }

            if (!$after_decl && $self->_is_call_word($el, \@els, $i, $prev)) {
                my ($args, $next_i) = $self->_collect_args(\@els, $i + 1);
                my ($name, $ns) = $self->_split_name($w);
                my ($cid, $cnode) = $self->_record_call(
                    name      => $name,
                    namespace => $ns,
                    is_method => 0,
                    args      => $args,
                    parent    => $node,
                    el        => $el,
                    ctx       => $ctx,
                );
                push @{ $info->{calls} }, $cid;
                $info->{value} //= $cnode;
                $self->_source_for_call($cid, $cnode, $name, undef, $ctx);
                $self->_sinks_for_call($cid, $cnode, $name, 0, $args, $ctx);

                # A sanitising call that wraps the whole region cleans it.
                $self->_mark_sanitised_region($info, $name, $args, $next_i, \@els);
                $i = $next_i;
                ($prev, $prev_node) = ($el, $cnode);
                next;
            }

            # Bareword: a constant, a package name, or a hash key.
            $i++;
            $prev = $el;
            $prev_node = undef;
            next;
        }

        if ($el->isa('PPI::Token::Symbol')) {
            # A match on a constant pattern held in a variable: $x =~ $RE.
            if ($prev && $prev->isa('PPI::Token::Operator')
                && $prev->content eq '=~') {
                my $pat = $self->_constant_pattern($el->content,
                    (_line_col($el))[0]);
                if (defined $pat) {
                    my ($target, $thandle) = _match_target(\@els, $i);
                    my $match = $target && $self->_apply_match($target, $thandle,
                        $pat, $node, $ctx);
                    if (defined $match && $match eq 'validate') {
                        $info->{sanitized} = 1;
                        $info->{sanitizes} = _kinds_union(
                            $info->{sanitizes}, '*');
                    }
                    elsif (defined $match && $match eq 'anchored') {
                        $self->_drop_match_ref($info, $target);
                    }
                }
            }

            my ($handle, $next_i, $inner_refs) = $self->_consume_chain(\@els, $i, $node, $ctx);
            my ($vnode, $vid) = $self->_var_ref($el, $node, $ctx, $handle, 'read');
            # A subscript holds the key of the read, not its value:
            # `$models->{accelerated}{$key}` returns the stored entry, so the
            # taint of `$key` does not reach it.  The reads inside the
            # subscript are kept, tagged, so a query can still see them.
            push @{ $info->{refs} }, { var => $vid, node => $vnode, kind => 'variable' },
                map { { %$_, kind => 'subscript' } } @{ $inner_refs || [] };
            $info->{value} //= $vnode;
            $self->_record_source_var($vid, $vnode, $el, $ctx);
            $i = $next_i;
            ($prev, $prev_node) = ($el, $vnode);
            next;
        }

        if ($el->isa('PPI::Token::Magic')) {
            my $name = $el->content;
            if ($name eq '@_' or $name eq '$_') {
                my $vnode = $self->_node('Variable', $el, parent => $node,
                    name => $name, value => $name);
                my $vid = $self->_vid($name);
                $self->_var_access($vid, $vnode, $el, $ctx, '', 'read');
                push @{ $info->{refs} }, { var => $vid, node => $vnode, kind => 'variable' };
                ($prev, $prev_node) = ($el, $vnode);
                $i++;
                next;
            }
            $i++;
            next;
        }

        if ($el->isa('PPI::Token::Cast')) {
            # $$ref, @$ref, $#{...}
            my ($vnode, $vid);
            my $j = $i + 1;
            if ($j < @els && $els[$j]->isa('PPI::Token::Symbol')) {
                my $inner = $els[$j];
                my $inner_name = $inner->content;
                ($vnode, $vid) = $self->_var_ref($inner, $node, $ctx, '', 'read');
                push @{ $info->{refs} }, { var => $vid, node => $vnode, kind => 'variable' };
                # `\%ENV` hands the environment itself to whoever gets the
                # reference, so the reference is a source like `$ENV{...}`.
                $self->_record_source_var($vid, $vnode, $inner, $ctx);
                # The dereferenced variable is also the value.
                my ($dn) = $self->_node('Variable', $el, parent => $node,
                    name => $el->content . $inner_name,
                    value => $el->content . $inner_name);
                $j++;
            }
            else {
                $vnode = $self->_node('Cast', $el, parent => $node,
                    value => $self->_text($el));
            }
            $i = $j;
            ($prev, $prev_node) = ($el, $vnode);
            next;
        }

        if ($el->isa('PPI::Token::Quote::Single')
            or $el->isa('PPI::Token::Quote::Double')
            or $el->isa('PPI::Token::Quote::Literal')
            or $el->isa('PPI::Token::Quote::Interpolate')
            or $el->isa('PPI::Token::QuoteLike::Command')
            or $el->isa('PPI::Token::QuoteLike::Backtick')
            or $el->isa('PPI::Token::QuoteLike::Words')
            or $el->isa('PPI::Token::HereDoc')) {
            my $sinfo = $self->_string_token($el, $node, $ctx);
            push @{ $info->{refs} }, @{ $sinfo->{refs} };
            push @{ $info->{calls} }, @{ $sinfo->{calls} };
            $info->{value} //= $sinfo->{node};
            $i++;
            ($prev, $prev_node) = ($el, $sinfo->{node});
            next;
        }

        if ($el->isa('PPI::Token::Regexp::Match')
            or $el->isa('PPI::Token::Regexp::Substitute')
            or $el->isa('PPI::Token::Regexp::Transliterate')
            or $el->isa('PPI::Token::QuoteLike::Regexp')) {
            my $rinfo = $self->_regex_token($el, $node, $ctx, \@els, $i);
            push @{ $info->{refs} }, @{ $rinfo->{refs} };
            push @{ $info->{calls} }, @{ $rinfo->{calls} };
            $info->{value} //= $rinfo->{node};
            $self->_drop_match_ref($info, $rinfo->{clean_target});
            if ($rinfo->{sanitized}) {
                $info->{sanitized} = 1;
                $info->{sanitizes} = _kinds_union($info->{sanitizes}, $rinfo->{sanitizes});
            }
            $i++;
            ($prev, $prev_node) = ($el, $rinfo->{node});
            next;
        }

        if ($el->isa('PPI::Token::QuoteLike::Readline')) {
            my $text = $el->content;
            my $vnode = $self->_node('Readline', $el, parent => $node, value => $text);
            $info->{value} //= $vnode;
            if ($text eq '<>' or $text =~ /^<\s*STDIN\s*>$/) {
                my $cid = $self->_synthetic_call('readline', $vnode, $node, $ctx,
                    description => 'standard input');
                push @{ $info->{calls} }, $cid;
                $info->{source} //= 'stdin';
                $self->_record_source($vnode, 'readline', 'standard input', undef, $ctx);
            }
            $i++;
            ($prev, $prev_node) = ($el, $vnode);
            next;
        }

        if ($el->isa('PPI::Token::Number')) {
            my $vnode = $self->_node('Number', $el, parent => $node,
                value => $el->content);
            $info->{value} //= $vnode;
            $self->{db}->insert('literals', {
                kind => 'number', value => $el->content,
                file => $self->{file_id}, line => scalar _line_col($el),
                node => $vnode,
            });
            $i++;
            ($prev, $prev_node) = ($el, $vnode);
            next;
        }

        if ($el->isa('PPI::Structure::List')
            or $el->isa('PPI::Structure::Constructor')
            or $el->isa('PPI::Structure::Condition')
            or $el->isa('PPI::Structure::For')) {
            my @inner = $self->_structure_elements($el);
            my $sub = $self->_region(\@inner, $node, $ctx);
            push @{ $info->{refs} }, @{ $sub->{refs} };
            push @{ $info->{calls} }, @{ $sub->{calls} };
            if ($sub->{sanitized}) {
                $info->{sanitized} = 1;
                $info->{sanitizes} = _kinds_union($info->{sanitizes}, $sub->{sanitizes});
            }
            if (defined $sub->{value}) {
                $info->{value} //= $sub->{value};
                $prev_node = $sub->{value};
            }
            else {
                $prev_node = $sub->{node};
            }
            $i++;
            ($prev) = ($el);
            next;
        }

        if ($el->isa('PPI::Structure::Block')) {
            # sort/map/grep blocks and anonymous hash values.  An anonymous
            # sub's body is not file scope: its `shift` shifts @_, not @ARGV.
            my $bnode = $self->_node('Block', $el, parent => $node);
            my @stmts = grep { $_->isa('PPI::Statement') } $el->schildren;
            my $bctx = _is_sub_block(\@els, $i) ? { %$ctx, in_sub => 1 } : $ctx;
            if (@stmts) {
                $self->_visit_block($el, $bnode, $bctx);
            }
            else {
                my @inner = $self->_structure_elements($el);
                my $sub = $self->_region(\@inner, $bnode, $bctx);
                push @{ $info->{refs} }, @{ $sub->{refs} };
                push @{ $info->{calls} }, @{ $sub->{calls} };
            }
            $i++;
            ($prev, $prev_node) = ($el, $bnode);
            next;
        }

        if ($el->isa('PPI::Statement::Variable')) {
            my $before = $self->{counts}{calls} // 0;
            $self->_visit_declaration($el, $node, $ctx);
            $i++;
            ($prev, $prev_node) = ($el, undef);
            next;
        }

        if ($el->isa('PPI::Statement')) {
            $self->_visit_statement($el, $node, $ctx);
            $i++;
            next;
        }

        if ($el->isa('PPI::Token::Operator')) {
            my $op = $el->content;
            my $onode = $self->_node('Operator', $el, parent => $node, value => $op);
            $invocant_node = $prev_node if $op eq '->';
            $i++;
            ($prev, $prev_node) = ($el, $onode);
            next;
        }

        $i++;
        $prev = $el;
        $prev_node = undef;
    }

    return $info;
}

# Elements inside a List/Condition/Constructor structure, flattened so that
# top-level commas can be found.
sub _structure_elements {
    my ($self, $struct) = @_;
    my @out;
    for my $child ($struct->schildren) {
        if ($child->isa('PPI::Statement')) {
            push @out, $child->schildren;
        }
        else {
            push @out, $child;
        }
    }
    return @out;
}

# The subscript/dereference chain that follows a variable: $h{k}, $a[0],
# $obj->{k}[1].  Returns (handle_text, index_of_next_element).
sub _consume_chain {
    my ($self, $els, $i, $parent, $ctx) = @_;
    my $handle = '';
    my @refs;
    my $j = $i + 1;
    while ($j < @$els) {
        my $el = $els->[$j];
        if ($el->isa('PPI::Structure::Subscript')) {
            $handle .= $el->content;
            if (defined $parent) {
                my @inner = $self->_structure_elements($el);
                my $sub = $self->_region(\@inner, $parent, $ctx);
                push @refs, @{ $sub->{refs} };
            }
            $j++;
            next;
        }
        if ($el->isa('PPI::Token::Operator') && $el->content eq '->') {
            my $nxt = $els->[$j + 1];
            if ($nxt && $nxt->isa('PPI::Structure::Subscript')) {
                $handle .= '->' . $nxt->content;
                if (defined $parent) {
                    my @inner = $self->_structure_elements($nxt);
                    my $sub = $self->_region(\@inner, $parent, $ctx);
                    push @refs, @{ $sub->{refs} };
                }
                $j += 2;
                next;
            }
            last;
        }
        last;
    }
    $handle =~ s/\s+/ /g;
    $handle = substr($handle, 0, 80) . '...' if length $handle > 80;
    return ($handle, $j, \@refs);
}

# ---------------------------------------------------------------------------
# Calls
# ---------------------------------------------------------------------------

sub _is_call_word {
    my ($self, $el, $els, $i, $prev) = @_;
    my $w = $el->content;

    return 0 if $prev && $prev->isa('PPI::Token::Operator')
        && $prev->content =~ /^(?:=>|->|::)$/;
    return 0 if $prev && $prev->isa('PPI::Token::Word')
        && $prev->content =~ /^(?:sub|use|no|package)$/;
    # $h{word} and @{word}: hash keys and symbol table entries.
    return 0 if $el->parent && $el->parent->isa('PPI::Structure::Subscript');

    my $next = $els->[$i + 1];
    return 1 if $next && $next->isa('PPI::Structure::List');
    return 1 if $BUILTIN{$w};
    return 0 if $next && $next->isa('PPI::Token::Operator')
        && $next->content !~ /^(?:\.|x)$/;
    return 1 if $next && (
        $next->isa('PPI::Token::Symbol')
        or $next->isa('PPI::Token::Magic')
        or $next->isa('PPI::Token::Quote::Single')
        or $next->isa('PPI::Token::Quote::Double')
        or $next->isa('PPI::Token::Quote::Literal')
        or $next->isa('PPI::Token::Quote::Interpolate')
        or $next->isa('PPI::Token::QuoteLike::Command')
        or $next->isa('PPI::Token::QuoteLike::Readline')
        or $next->isa('PPI::Token::Regexp::Match')
        or $next->isa('PPI::Token::HereDoc')
        or $next->isa('PPI::Token::Cast')
        or $next->isa('PPI::Token::Number')
        or $next->isa('PPI::Structure::Constructor')
    );
    return 0;
}

# Split the region after a function name into argument element lists.
sub _collect_args {
    my ($self, $els, $from) = @_;
    return ([], $from) if $from > $#$els;
    my $next = $els->[$from];
    if ($next && $next->isa('PPI::Structure::List')) {
        my @inner = $self->_structure_elements($next);
        return ($self->_split_args(\@inner), $from + 1);
    }
    my @rest = @$els[$from .. $#$els];
    return ($self->_split_args(\@rest), scalar @$els);
}

sub _split_args {
    my ($self, $els) = @_;
    my @args;
    my @cur;
    my @sig = _significant(@$els);
    for my $i (0 .. $#sig) {
        my $el = $sig[$i];
        # `map`, `grep` and `sort` take the rest of the list when their
        # arguments are not in parentheses.  In `join ' ', map { ... } @a,
        # @b` the comma belongs to map, not to the outer call.
        if ($el->isa('PPI::Token::Word')
            && $el->content =~ /^(?:map|grep|sort)$/
            && !(defined $sig[$i + 1] && $sig[$i + 1]->isa('PPI::Structure::List'))) {
            push @cur, @sig[$i .. $#sig];
            last;
        }
        if ($el->isa('PPI::Token::Operator')
            && ($el->content eq ',' or $el->content eq '=>')) {
            push @args, [@cur];
            @cur = ();
            next;
        }
        push @cur, $el;
    }
    push @args, [@cur] if @cur;
    return \@args;
}

# A leading filehandle in the first region of a print-family call: a bareword
# such as STDERR, a scalar such as $fh, or a block such as {$fh}, followed by
# the start of another term.  Returns (\@handle, \@rest), or an empty list when
# the region has no handle.
sub _split_handle {
    my ($els) = @_;
    return () unless @$els >= 2;
    my ($first, $next) = @$els;

    my $is_handle =
          $first->isa('PPI::Structure::Block')
        || $first->isa('PPI::Structure::Constructor')
        || ($first->isa('PPI::Token::Symbol') && $first->content =~ /^\$\w+$/)
        || ($first->isa('PPI::Token::Word') && $first->content =~ /^[A-Z][A-Z0-9_]*$/);
    return () unless $is_handle;

    # What follows must start a term; an operator or subscript means the first
    # element is part of the format expression instead.
    my $term =
          $next->isa('PPI::Token::Quote')
        || $next->isa('PPI::Token::HereDoc')
        || $next->isa('PPI::Token::Number')
        || $next->isa('PPI::Token::Symbol')
        || $next->isa('PPI::Token::Cast')
        || $next->isa('PPI::Token::Word')
        || ($next->isa('PPI::Structure::List') && $first->isa('PPI::Token::Word'));
    return () unless $term;

    return ([ $first ], [ @{$els}[1 .. $#$els] ]);
}

sub _split_name {
    my ($self, $word) = @_;
    if ($word =~ /^(.*)::([^:]+)$/) {
        return ($2, $1);
    }
    return ($word, undef);
}

sub _record_call {
    my ($self, %a) = @_;

    my $name = $a{name} // '';
    my $is_method = $a{is_method} ? 1 : 0;
    my $ns = $a{namespace};
    my $args = $a{args} || [];

    my $node = $self->_node($is_method ? 'MethodCall' : 'Call', $a{el},
        parent => $a{parent},
        name   => $name,
        value  => $a{el} ? $self->_text($a{el}) : $name);

    my ($line, $col) = $a{el} ? _line_col($a{el}) : (undef, undef);

    my $call_id = $self->{db}->insert('calls', {
        name       => $name,
        qualified  => defined $ns ? "$ns\::$name" : $name,
        namespace  => $ns,
        node       => $node,
        sub        => $a{ctx}{sub},
        package    => $a{ctx}{pkg},
        file       => $self->{file_id},
        line       => $line,
        col        => $col,
        is_method  => $is_method,
        invocant   => $a{invocant},
        nargs      => scalar @$args,
        is_builtin => $BUILTIN{$name} ? 1 : 0,
    });
    $self->{counts}{calls}++;

    # printf FH $format, LIST: the handle is not part of the format, so it must
    # not be read as the first argument.  It is still walked, so reads of a
    # handle variable are recorded.
    if (!$is_method && $name eq 'printf' && @$args) {
        my ($handle, $rest) = _split_handle($args->[0]);
        if ($handle) {
            $self->_region($handle, $node, $a{ctx});
            $args = [ $rest, @{$args}[1 .. $#$args] ];
        }
    }

    # `map { quotemeta($_) } @list` runs every element through the sanitiser,
    # so the map result is clean for the kinds the sanitiser clears.
    my $map_sanitizes;
    if (!$is_method && $name eq 'map' && @$args) {
        $map_sanitizes = $self->_map_sanitizer($args->[0]);
    }

    my @arg_infos;
    my $pos = 0;
    for my $arg_els (@$args) {
        my $info = $self->_arg_region($arg_els, $node, $a{ctx});
        if (defined $map_sanitizes) {
            $info->{sanitized} = 1;
            $info->{sanitizes} = _kinds_union($info->{sanitizes}, $map_sanitizes);
        }
        push @arg_infos, $info;
        my $arg_id = $self->{db}->insert('call_args', {
            call         => $call_id,
            position     => $pos,
            node         => $info->{node},
            value        => $info->{value} // $info->{node},
            text         => $info->{text},
            sanitized    => $info->{sanitized} ? 1 : 0,
            sanitizes    => $info->{sanitized} ? $info->{sanitizes} : undef,
            source       => $info->{source},
            nested_calls => join(',', @{ $info->{calls} }),
        });
        $self->_refs('arg', $arg_id, $info->{refs});
        $pos++;
    }

    $self->_record_container_update($call_id, $name, \@arg_infos, $node, $line, $a{ctx});
    $self->_record_option_values($name, \@arg_infos, $node, $line, $a{ctx});

    return ($call_id, $node);
}

# GetOptions('file=s' => \$file) leaves the value in $file, which the call
# graph alone cannot see: the argument is only a reference.  Model each
# reference argument as an assignment from @ARGV so option values carry taint.
our %OPTION_PARSER = map { $_ => 1 } qw(
    GetOptions GetOptionsFromArray GetOptionsFromString
    Getopt::Long::GetOptions Getopt::Long::GetOptionsFromArray
    getopts getopt
);

sub _record_option_values {
    my ($self, $name, $infos, $call_node, $line, $ctx) = @_;
    return 0 unless $OPTION_PARSER{$name};

    my $count = 0;
    for my $info (@$infos) {
        my $text = $info->{text} // '';
        next unless $text =~ /^\s*\\\s*[\$\@\%]/;

        my %seen;
        for my $ref (@{ $info->{refs} || [] }) {
            my $vid = ref $ref eq 'HASH' ? $ref->{var} : $ref;
            next unless defined $vid;
            next if $seen{$vid}++;

            $self->{db}->insert('assignments', {
                var          => $vid,
                lhs_node     => $info->{node},
                rhs_node     => $info->{node},
                value        => $info->{node},
                op           => 'getoptions',
                sub          => $ctx->{sub},
                file         => $self->{file_id},
                line         => $line,
                statement    => $call_node,
                sanitized    => 0,
                source       => 'command line arguments @ARGV',
                nested_calls => '',
            });
            $self->{counts}{assignments}++;
            $count++;
        }
    }
    return $count;
}

# The sanitiser kinds a `map` block clears, or undef.  Only a block whose sole
# statement is a sanitiser call on `$_` counts: `map { quotemeta($_) } @list`
# or `map { quotemeta $_ } @list`.
sub _map_sanitizer {
    my ($self, $els) = @_;
    my @real = _significant(@{ $els || [] });
    return undef unless @real && $real[0]->isa('PPI::Structure::Block');

    my @stmts = grep { $_->isa('PPI::Statement') } $real[0]->schildren;
    return undef unless @stmts == 1;
    my @body = _significant($stmts[0]->schildren);
    return undef unless @body == 2;

    my $word = $body[0];
    return undef unless $word->isa('PPI::Token::Word');
    my $kinds = sanitizer_kinds($word->content);
    return undef unless defined $kinds;

    my $arg = $body[1];
    my @arg_els = $arg->isa('PPI::Structure::List')
        ? _significant($self->_structure_elements($arg))
        : ($arg);
    return undef unless @arg_els == 1;
    return $kinds if $arg_els[0]->isa('PPI::Token::Magic')
        && $arg_els[0]->content eq '$_';
    return undef;
}

# Like _region, but for one call argument.  Handles `my $fh` declarations in
# argument position.
sub _arg_region {
    my ($self, $els, $parent, $ctx) = @_;

    my @els = _significant(@$els);

    # open(my $fh, ...) and other declarations in argument position.
    if (@els >= 2
        && $els[0]->isa('PPI::Token::Word')
        && $els[0]->content =~ /^(?:my|our|local|state)$/
        && $els[1]->isa('PPI::Token::Symbol')) {
        my $type = $els[0]->content;
        my $sym  = $els[1];
        my ($vn, $vid) = $self->_declare_var($sym, $type, $parent, $ctx);
        my ($op) = grep {
            $els[$_]->isa('PPI::Token::Operator') && $els[$_]->content eq '='
        } 2 .. $#els;
        if (defined $op) {
            my @rhs = @els[$op + 1 .. $#els];
            my $r = $self->_region(\@rhs, $parent, $ctx);
            return { %$r, node => $vn };
        }
        return { node => $vn, refs => [], calls => [], sanitized => 0,
                 text => $self->_text($sym) };
    }

    return $self->_region(\@els, $parent, $ctx);
}

sub _synthetic_call {
    my ($self, $name, $value_node, $parent, $ctx, %opt) = @_;
    my $value_el = $opt{el};
    my ($vline, $vcol) = $value_el ? _line_col($value_el) : (undef, undef);
    my $call_id = $self->{db}->insert('calls', {
        name      => $name,
        qualified => $name,
        node      => $parent,
        sub       => $ctx->{sub},
        package   => $ctx->{pkg},
        file      => $self->{file_id},
        line      => $opt{line} // $vline,
        col       => $opt{col} // $vcol,
        is_method => 0,
        nargs     => 1,
        is_builtin => 1,
    });
    my $arg_id = $self->{db}->insert('call_args', {
        call     => $call_id,
        position => 0,
        node     => $value_node,
        text     => $opt{text},
        source   => $opt{source},
        nested_calls => join(',', @{ $opt{calls} || [] }),
    });
    $self->_refs('arg', $arg_id, $opt{refs});
    return $call_id;
}

# ---------------------------------------------------------------------------
# Sources and sinks
# ---------------------------------------------------------------------------

# push/unshift append to a container: model them as assignments so taint
# follows values into arrays and hashes.
sub _record_container_update {
    my ($self, $call_id, $name, $infos, $call_node, $line, $ctx) = @_;
    return 0 unless $name eq 'push' or $name eq 'unshift';
    return 0 unless @$infos >= 2;

    my $first = $infos->[0];
    my $text = $first->{text} // '';
    return 0 unless $text =~ /^[\$\@\%][A-Za-z_]\w*$/;

    my @refs;
    my @calls;
    for my $i (1 .. $#$infos) {
        push @refs, @{ $infos->[$i]{refs} || [] };
        push @calls, @{ $infos->[$i]{calls} || [] };
    }

    my $vid = $self->_vid($text, line => $line);
    my $id = $self->{db}->insert('assignments', {
        var         => $vid,
        lhs_node    => $first->{node},
        rhs_node    => $infos->[1]{node},
        value       => $infos->[1]{value} // $infos->[1]{node},
        op          => $name,
        sub         => $ctx->{sub},
        file        => $self->{file_id},
        line        => $line,
        statement   => $call_node,
        sanitized   => 0,
        nested_calls => join(',', @calls),
    });
    $self->_refs('assignment', $id, \@refs);
    $self->_mark_assignment_calls($id, $vid, \@calls);
    return 1;
}

# Record which assignment a call feeds, including calls nested inside the
# call's own arguments ($token = int(rand(100)) marks both int() and rand()).
sub _mark_assignment_calls {
    my ($self, $assignment_id, $var_id, $call_ids, $depth) = @_;
    $depth //= 0;
    return 0 if $depth > 6;
    for my $cid (@{ $call_ids || [] }) {
        next unless defined $cid && length $cid;
        $self->{db}->do(
            'UPDATE calls SET assignment = ?, variable = ? WHERE id = ?',
            $assignment_id, $var_id, $cid);
        my $rows = $self->{db}->rows('call_args', ['nested_calls'],
            where => { call => $cid });
        my @inner = grep { length }
            map { split /,/, ($_->{nested_calls} // '') } @$rows;
        $self->_mark_assignment_calls($assignment_id, $var_id, \@inner, $depth + 1)
            if @inner;
    }
    return 1;
}

sub _arg_text {
    my ($self, $call_id, $position) = @_;
    return $self->{db}->value('call_args', 'text',
        where => { call => $call_id, position => $position });
}

sub _record_source {
    my ($self, $node, $kind, $description, $var, $ctx) = @_;
    my $line = $self->{db}->node_line($node);
    $self->{db}->insert('taint_sources', {
        node => $node, kind => $kind, description => $description,
        var => $var, file => $self->{file_id}, line => $line,
    });
    $self->{counts}{sources}++;
    return 1;
}

sub _record_source_var {
    my ($self, $vid, $node, $el, $ctx) = @_;
    my $name = $el->content // '';
    if ($name =~ /^(?:\$ENV|%ENV)$/) {
        $self->_record_source($node, 'environment',
            'environment variable %ENV', $vid, $ctx);
    }
    elsif ($name =~ /^(?:\@ARGV|\$ARGV)$/) {
        $self->_record_source($node, 'argv',
            'command line arguments @ARGV', $vid, $ctx);
    }
    return 1;
}

sub _source_for_call {
    my ($self, $cid, $cnode, $name, $invocant, $ctx) = @_;

    my $desc;
    if (exists $SOURCE_CALL{$name}) {
        # $self->param is an attribute accessor, not user input.
        if ($invocant && $invocant->isa('PPI::Token::Symbol')
            && $invocant->content =~ /^\$(?:self|class)$/) {
            return 0;
        }
        $desc = $SOURCE_CALL{$name};
    }
    elsif ($name eq 'readline') {
        $desc = 'file handle input';
    }
    elsif ($name eq 'shift' && !$ctx->{sub} && !$ctx->{in_sub}) {
        # Only a file-scope shift reads @ARGV; inside an anonymous sub it
        # reads @_, which is not user input by itself.
        $desc = 'command line arguments @ARGV';
    }
    else {
        return 0;
    }

    my $line = $self->{db}->value('calls', 'line', where => { id => $cid });
    $self->{db}->insert('taint_sources', {
        node => $cnode, kind => 'call', description => $desc,
        file => $self->{file_id}, line => $line,
    });
    $self->{counts}{sources}++;
    return 1;
}

sub _sinks_for_call {
    my ($self, $cid, $cnode, $name, $is_method, $args, $ctx) = @_;

    my $nargs = scalar @$args;
    my $call_line = $self->{db}->node_line($cnode);
    my @specs;

    if ($name eq 'open') {
        # open($fh, $path) treats $path as a shell command when it contains a
        # pipe; open($fh, $mode, $path) is safe from the shell but can still
        # traverse directories.
        push @specs, { args => [1], kind => 'CommandInjection',
                       description => 'two-argument open() mode/path is passed to the shell' }
            if $nargs <= 2;
        push @specs, { args => [ $nargs >= 3 ? 2 : 1 ], kind => 'PathTraversal',
                       description => 'file path opened from untrusted data' }
            if $nargs >= 2;
    }

    for my $spec (@SINKS) {
        my ($sname, $opt) = @$spec;
        next unless $sname eq $name;
        next if defined $opt->{method} && $opt->{method} != $is_method;
        push @specs, { %$opt, description => "$sname() is a $opt->{kind} sink" };
    }

    return 0 unless @specs;

    my $arg_node_for = sub {
        my ($pos) = @_;
        return $cnode if $pos >= $nargs;
        my $node = $self->{db}->value('call_args', 'node',
            where => { call => $cid, position => $pos });
        return $node ? $node : $cnode;
    };

    my $seen = {};
    for my $spec (@specs) {
        my @positions;
        if ($spec->{args} eq 'all') {
            @positions = (0 .. ($nargs ? $nargs - 1 : 0));
        }
        elsif ($spec->{args} eq 'rest') {
            @positions = ($spec->{from} .. $nargs - 1);
        }
        elsif ($spec->{args} eq 'command') {
            # system() and exec() only invoke a shell with a single argument
            # (or with an explicit shell as the program).
            @positions = (0);
            if ($nargs >= 3) {
                my $prog = $self->_arg_text($cid, 0);
                push @positions, 2
                    if defined $prog && $prog =~ /\b(?:ba|z|k|c|da)?sh\b/;
            }
        }
        else {
            @positions = @{ $spec->{args} };
        }
        for my $pos (@positions) {
            next unless defined $pos;
            next if $seen->{ $spec->{kind} . ':' . $pos }++;
            my $node = $arg_node_for->($pos);
            my $line = $self->{db}->node_line($node);
            next if $self->_sink_suppressed($spec->{kind}, $line)
                || (defined $call_line && $call_line != $line
                    && $self->_sink_suppressed($spec->{kind}, $call_line));
            $self->{db}->insert('taint_sinks', {
                node        => $node,
                kind        => $spec->{kind},
                description => $spec->{description},
                arg_index   => $pos,
                call        => $cid,
                file        => $self->{file_id},
                line        => $line,
            });
            $self->{counts}{sinks}++;
        }
    }
    return 1;
}

# `# codeql4perl-ignore [query-id, ...]` silences the sinks on its own line,
# and on the next line when the comment stands alone. With no query id it
# silences every suppressed query for those lines.
sub _parse_suppressions {
    my ($doc, $text) = @_;
    my @lines = split /\n/, $text, -1;
    my %by_line;

    # PPI's find() hands back an array reference even in list context.
    for my $comment (@{ $doc->find('PPI::Token::Comment') || [] }) {
        my $content = $comment->content;
        next unless $content =~ /^\s*#\s*codeql4perl-ignore\b(.*)$/;
        my $rest = $1 // '';

        my @ids;
        if ($rest =~ /^\s*\[([^\]]*)\]/) {
            @ids = grep { length } split /[\s,]+/, $1;
        }
        elsif ($rest =~ /^\s+([A-Za-z0-9_.\/-]+)/) {
            @ids = ($1);
        }

        my $line = $comment->line_number or next;
        my $col  = $comment->column_number;
        my $prefix = defined $col ? substr($lines[$line - 1] // '', 0, $col - 1) : '';
        my $entry = { ids => { map { $_ => 1 } @ids }, all => (@ids ? 0 : 1) };

        $by_line{$line} = $entry;
        $by_line{$line + 1} = $entry if $prefix =~ /^\s*$/;
    }
    return \%by_line;
}

sub _sink_suppressed {
    my ($self, $kind, $line) = @_;
    return 0 unless defined $line;
    my $suppressions = $self->{suppressions} or return 0;
    my $entry = $suppressions->{$line} or return 0;
    return 1 if $entry->{all};
    my $id = $SINK_QUERY_ID{$kind} or return 0;
    return $entry->{ids}{$id} ? 1 : 0;
}

# Inline suppressions are also stored as facts, because the literal and
# call-pattern queries are evaluated when the query runs, after extraction
# has finished.  A bare comment records one row with an empty query id.  The
# same entry is stored for the comment's own line and for the next line when
# the comment stands alone, so the engine asks only about the reported line.
sub _record_suppressions {
    my ($self, $file_id) = @_;
    my $suppressions = $self->{suppressions} or return 1;
    my $db = $self->{db};
    for my $line (sort { $a <=> $b } keys %$suppressions) {
        my $entry = $suppressions->{$line};
        if ($entry->{all}) {
            $db->insert('suppressions',
                { file => $file_id, line => $line, query_id => '' });
            next;
        }
        $db->insert('suppressions',
            { file => $file_id, line => $line, query_id => $_ })
            for sort keys %{ $entry->{ids} };
    }
    return 1;
}

# ---------------------------------------------------------------------------
# Strings, regexes and heredocs
# ---------------------------------------------------------------------------

sub _string_token {
    my ($self, $el, $parent, $ctx) = @_;

    my $kind = 'String';
    $kind = 'Command' if $el->isa('PPI::Token::QuoteLike::Command')
        or $el->isa('PPI::Token::QuoteLike::Backtick');
    $kind = 'Heredoc' if $el->isa('PPI::Token::HereDoc');

    my ($quote, $body) = ('', '');
    if ($el->isa('PPI::Token::HereDoc')) {
        my @hd = eval { $el->heredoc };
        $body = join('', @hd);
        $quote = 'heredoc';
    }
    else {
        my $parts = _literal_parts($el->content);
        $quote = $parts->{prefix} . $parts->{delim};
        $body  = $parts->{body};
    }

    my $interpolates = ($quote eq 'heredoc')
        || (!$el->isa('PPI::Token::Quote::Single')
            && !$el->isa('PPI::Token::Quote::Literal')
            && !$el->isa('PPI::Token::QuoteLike::Words'));

    my ($line, $col) = _line_col($el);
    my $node = $self->_node($kind . 'Literal', $el, parent => $parent,
        value => $body);
    $self->{db}->insert('literals', {
        kind => lc $kind, value => substr($body, 0, 400),
        file => $self->{file_id}, line => $line, node => $node,
    });

    my $string_id = $self->{db}->insert('strings', {
        node => $node, quote => $quote, value => substr($body, 0, 400),
        interpolates => $interpolates ? 1 : 0,
        file => $self->{file_id}, line => $line,
    });
    $self->{counts}{strings}++;

    my @refs;
    my @calls;
    if ($interpolates) {
        my @parts = @{ CodeQL4Perl::Interpolate::scan($body,
            line => $kind eq 'Heredoc' ? $line + 1 : $line,
            col  => 1) };
        for my $part (@parts) {
            next unless $part->{type} eq 'var';
            my $vid = $self->_vid($part->{name}, line => $part->{line});
            my $inode = $self->_node('Interpolation', undef, parent => $node,
                name  => $part->{name},
                value => $part->{text},
                line  => $part->{line},
                col   => $part->{col});
            $self->{db}->insert('interpolations', {
                string => $string_id, var => $vid, handle => $part->{handle},
                offset => $part->{offset}, line => $part->{line},
                col => $part->{col}, node => $inode,
            });
            $self->_var_access($vid, $inode, undef, $ctx, $part->{handle}, 'read',
                $part->{line}, $part->{col});
            push @refs, { var => $vid, node => $inode, kind => 'interpolation' };
            if ($part->{name} =~ /^(?:\$ENV|%ENV|\@ARGV|\$ARGV)$/) {
                $self->_record_source($inode, 'environment',
                    'environment variable %ENV', $vid, $ctx);
            }
        }
    }

    # Backticks and qx are shell command execution.
    if ($kind eq 'Command') {
        my $cid = $self->_synthetic_call('qx', $node, $parent, $ctx,
            text => substr($body, 0, 60), line => $line, col => $col,
            refs => \@refs);
        push @calls, $cid;
        $self->_sinks_for_call($cid, $node, 'qx', 0,
            [ [ $el ] ], $ctx);
    }

    return { node => $node, refs => \@refs, calls => \@calls };
}

sub _regex_token {
    my ($self, $el, $parent, $ctx, $els, $i) = @_;

    my $parts = _literal_parts($el->content);
    my $prefix = $parts->{prefix};
    my $body = $parts->{body};
    my ($line, $col) = _line_col($el);

    my $node = $self->_node('RegexLiteral', $el, parent => $parent,
        value => $body);
    $self->{db}->insert('literals', {
        kind => 'regex', value => substr($body, 0, 400),
        file => $self->{file_id}, line => $line, node => $node,
    });
    $self->{counts}{regexes}++;

    my $string_id = $self->{db}->insert('strings', {
        node => $node, quote => $prefix . $parts->{delim},
        value => substr($body, 0, 400), interpolates => 1,
        file => $self->{file_id}, line => $line,
    });

    my @refs;
    my @calls;
    my @parts = @{ CodeQL4Perl::Interpolate::scan($body, line => $line, col => 1) };
    for my $part (@parts) {
        next unless $part->{type} eq 'var';
        my $vid = $self->_vid($part->{name}, line => $part->{line});
        my $inode = $self->_node('Interpolation', undef, parent => $node,
            name  => $part->{name},
            value => $part->{text},
            line  => $part->{line},
            col   => $part->{col});
        $self->{db}->insert('interpolations', {
            string => $string_id, var => $vid, handle => $part->{handle},
            offset => $part->{offset}, line => $part->{line},
            col => $part->{col}, node => $inode,
        });
        $self->_var_access($vid, $inode, undef, $ctx, $part->{handle}, 'read',
            $part->{line}, $part->{col});
        push @refs, { var => $vid, node => $inode, kind => 'interpolation' };
    }

    # qr// compiles a pattern, possibly from untrusted input.
    if ($prefix eq 'qr') {
        my $cid = $self->_synthetic_call('qr', $node, $parent, $ctx,
            text => substr($body, 0, 60), line => $line, col => $col,
            refs => \@refs);
        push @calls, $cid;
        $self->_sinks_for_call($cid, $node, 'qr', 0, [ [ $el ] ], $ctx);
    }

    # A match on a literal pattern changes the variable it ran on, as does a
    # match on a constant pattern held in a variable.
    my ($target, $match);
    if ($prefix eq '' or $prefix eq 'm') {
        my $handle;
        ($target, $handle) = _match_target($els, $i);
        $match = $self->_apply_match($target, $handle, $body, $node, $ctx)
            if $target;
    }
    my $validates = defined $match && $match eq 'validate';
    my $clean_target = defined $match && $match eq 'anchored' ? $target : undef;

    # A validation guard is not tied to one kind of sink.  An anchored match
    # makes only its result clean, so the caller drops the target's ref.
    return { node => $node, refs => \@refs, calls => \@calls,
        sanitized => $validates, sanitizes => $validates ? '*' : undef,
        clean_target => $clean_target };
}

# What a match does to the variable it ran on.  A restrictive anchored check
# validates that variable:
#   if ($name =~ /^[A-Za-z0-9_-]+$/) { ... }
# The capture of such a check is clean too.  A pattern that is not anchored at
# both ends can capture part of an untrusted value, so every capture group
# copies the taint of what it matched: record that as an assignment of $1, $2,
# and so on.  The target can be a subscript, as in $h{k} =~ /re/, so the read
# keeps its subscript chain.  Returns 'validate' when the pattern validates
# the target, 'anchored' when the match result is clean, or undef.
sub _apply_match {
    my ($self, $target, $handle, $body, $node, $ctx) = @_;
    return undef unless $target;

    my ($line) = _line_col($target);

    if (_is_validating_pattern($body)) {
        my $vid = $self->_vid($target->content, line => $line);
        $self->{db}->insert('sanitized_vars', {
            var => $vid, file => $self->{file_id}, line => $line,
            node => $node, reason => 'anchored pattern match',
        });
        return 'validate';
    }
    # An anchored match can only capture the whole value, so its result and
    # any list-assigned capture are clean.  The target itself is not validated
    # for later uses, so the match region drops the target's read ref instead.
    return 'anchored' if _is_anchored_pattern($body);

    my ($tref, $vid) = $self->_var_ref($target, $node, $ctx, $handle, 'read');
    return undef unless defined $vid;

    for my $n (1 .. _capture_count($body)) {
        my $cap = $self->_vid("\$$n", line => $line);
        my $id = $self->{db}->insert('assignments', {
            var => $cap, lhs_node => $node, lhs_handle => '',
            rhs_node => $node, value => $node, op => 'capture',
            sub => $ctx->{sub}, file => $self->{file_id},
            line => $line, statement => $node, nested_calls => '',
        });
        $self->_refs('assignment', $id,
            [ { var => $vid, node => $tref, kind => 'variable' } ]);
        $self->{counts}{assignments}++;
    }
    return undef;
}

# An anchored match is clean, so the variable it matched is not a value the
# expression carries.  Remove its read ref from the region; any other ref in
# the expression still taints it.
sub _drop_match_ref {
    my ($self, $info, $target) = @_;
    return 0 unless $target;
    my ($line) = _line_col($target);
    my $vid = $self->_vid($target->content, line => $line);
    return 0 unless defined $vid;
    my $refs = $info->{refs} ||= [];
    for (my $i = $#$refs; $i >= 0; $i--) {
        next unless defined $refs->[$i]{var} && $refs->[$i]{var} == $vid;
        next unless ($refs->[$i]{kind} // 'variable') eq 'variable';
        splice(@$refs, $i, 1);
        return 1;
    }
    return 0;
}

# Is the pattern anchored at both ends?  A match can only capture part of an
# untrusted value when it is not, so then $1 carries the taint on.
sub _is_anchored_pattern {
    my ($body) = @_;
    return 0 unless defined $body;
    return 0 unless $body =~ /\A(?:\^|\\A)/;
    return $body =~ /(?:\$|\\z)\z/ ? 1 : 0;
}

sub _is_validating_pattern {
    my ($body) = @_;
    return 0 unless defined $body;
    return 0 unless $body =~ /^\^(?:\[[^\]]+\]|\\d|\\w|\\S|\\A)(?:[+*?]|\{1,\d*\})?\$$/
        or $body =~ /^\^\[[^\]]+\]\{?\d*,?\d*\}?\$$/;
    # A pattern with alternation or a wildcard is not a validation.
    return 0 if $body =~ /\|/;
    return 0 if $body =~ /\[\s*\^/;
    return 0 if $body =~ /\.\*/;
    return 1;
}

# Every statement under a node, at any depth.
sub _each_statement {
    my ($node, $cb) = @_;
    for my $child ($node->schildren) {
        $cb->($child) if $child->isa('PPI::Statement');
        _each_statement($child, $cb) if $child->isa('PPI::Node');
    }
    return;
}

# Constant patterns a file names: `my $RE = qr/.../`,
# `Readonly my $RE => qr/.../`, or a quoted pattern string.  A match on such a
# variable is the same check as a match on the literal pattern.  Returns a
# hash from the variable name to the bodies assigned to it, in file order.
sub _constant_patterns {
    my ($doc) = @_;

    my %pattern;
    _each_statement($doc, sub {
        my ($stmt) = @_;
        my @els = _significant($stmt->elements);
        for my $i (0 .. $#els - 2) {
            my ($lhs, $op, $rhs) = @els[ $i .. $i + 2 ];
            next unless $lhs->isa('PPI::Token::Symbol');
            next unless $op->isa('PPI::Token::Operator')
                && ($op->content eq '=' || $op->content eq '=>');

            my $body = _literal_pattern($rhs);
            next unless defined $body;
            push @{ $pattern{ $lhs->content } }, $body;
        }
    });
    return \%pattern;
}

# The body of a constant pattern token: qr/.../, '...', "..." or q(...).  A
# pattern that interpolates a variable is not a constant.
sub _literal_pattern {
    my ($el) = @_;
    return undef unless $el;
    return undef unless $el->isa('PPI::Token::QuoteLike::Regexp')
        || $el->isa('PPI::Token::Quote::Single')
        || $el->isa('PPI::Token::Quote::Double')
        || $el->isa('PPI::Token::Quote::Literal');

    my $parts = _literal_parts($el->content);
    my $body = $parts->{body};
    return undef unless defined $body && length $body;

    if ($el->isa('PPI::Token::QuoteLike::Regexp')
        || $el->isa('PPI::Token::Quote::Double')) {
        return undef if $body =~ /(?<!\\)\$(?=[A-Za-z_{])/
            || $body =~ /(?<!\\)\@(?=[A-Za-z_{])/;
    }
    return $body;
}

# The constant pattern a name resolves to at this point in the file.  A `my`
# or `Readonly my` variable is a different pattern in each scope, so the
# pattern of the nearest declaration wins.  The per-name scan is used only when
# the file names the pattern once, which covers a declaration below its match.
sub _constant_pattern {
    my ($self, $name, $line) = @_;

    my $vid = $self->_vid($name, line => $line);
    my $pat = $self->{pattern_by_vid}{$vid};
    return $pat if defined $pat;

    my $bodies = $self->{const_patterns}{$name};
    return undef unless $bodies && @$bodies == 1;
    return $bodies->[0];
}

# Remember the pattern a variable now holds, keyed by the variable it resolves
# to, so two same-named patterns in different scopes do not collide.
sub _remember_pattern {
    my ($self, $name, $el) = @_;
    my $body = _literal_pattern($el);
    return 0 unless defined $body;
    my $vid = $self->_vid($name);
    return 0 unless defined $vid;
    $self->{pattern_by_vid}{$vid} = $body;
    return 1;
}

# How many capture groups does the pattern body have?  `(?:...)`, `(?=...)`
# and the other `(?...)` forms do not capture; a named group does.  A `(`
# that is escaped or inside a character class is literal.
sub _capture_count {
    my ($body) = @_;
    return 0 unless defined $body;

    my $count = 0;
    my $in_class = 0;
    my $i = 0;
    while ($i < length $body) {
        my $c = substr($body, $i, 1);
        if ($c eq '\\') {
            $i += 2;
            next;
        }
        if ($in_class) {
            $in_class = 0 if $c eq ']';
            $i++;
            next;
        }
        if ($c eq '[') {
            $in_class = 1;
            $i++;
            next;
        }
        if ($c eq '(') {
            my $rest = substr($body, $i + 1);
            # Only `(?<name>`, `(?'name'` and `(?P<name>` capture.
            $count++ if $rest !~ /^\?/
                or $rest =~ /^\?(?:P?<[A-Za-z_]\w*>|'[A-Za-z_]\w*')/;
        }
        $i++;
    }
    return $count;
}

# The variable a match applies to, and its subscript chain: $x =~ /re/,
# $h{k} =~ /re/ or $obj->{k} =~ m{re}.  Returns (symbol, handle).
sub _match_target {
    my ($els, $i) = @_;
    return () if $i < 2;
    my $op = $els->[$i - 1];
    return () unless $op && $op->isa('PPI::Token::Operator')
        && $op->content =~ /^=~$/;

    my @chain;
    my $j = $i - 2;
    while ($j >= 0) {
        my $el = $els->[$j];
        if ($el->isa('PPI::Structure::Subscript')) {
            unshift @chain, $el->content;
            $j--;
            next;
        }
        if ($el->isa('PPI::Token::Operator') && $el->content eq '->') {
            my $nxt = $els->[$j + 1];
            if ($nxt && $nxt->isa('PPI::Structure::Subscript')) {
                unshift @chain, '->';
                $j--;
                next;
            }
        }
        last;
    }

    my $target = $j >= 0 ? $els->[$j] : undef;
    return () unless $target && $target->isa('PPI::Token::Symbol');

    my $handle = join('', @chain);
    $handle =~ s/\s+/ /g;
    return ($target, $handle);
}

# Split a literal token into prefix (q/qq/qr/m/s/tr), delimiter and body.
sub _literal_parts {
    my ($content) = @_;
    my %pair = ('(' => ')', '[' => ']', '{' => '}', '<' => '>');

    my $prefix = '';
    if ($content =~ /^(q|qq|qw|qx|qr|m|s|tr|y)(?=[^\w])/) {
        $prefix = $1;
        $content = substr($content, length $prefix);
    }

    my $delim = substr($content, 0, 1);
    my $close = $pair{$delim} // $delim;
    my ($body, $rest) = _take_delimited(substr($content, 1), $delim, $close);
    $body = '' unless defined $body;

    # s/// and tr/// have a second delimited section.
    if (($prefix eq 's' or $prefix eq 'tr' or $prefix eq 'y') && defined $rest) {
        my ($body2) = _take_delimited($rest, $delim, $close);
        $body .= $delim . ($body2 // '') if defined $body2;
    }

    return { prefix => $prefix, delim => $delim, body => $body };
}

sub _take_delimited {
    my ($text, $open, $close) = @_;
    my $depth = 0;
    my $body = '';
    for (my $i = 0; $i < length $text; $i++) {
        my $ch = substr($text, $i, 1);
        if ($ch eq '\\') {
            $body .= substr($text, $i, 2);
            $i++;
            next;
        }
        if ($open ne $close && $ch eq $open) { $depth++ }
        if ($ch eq $close) {
            if ($depth == 0) {
                return ($body, substr($text, $i + 1));
            }
            $depth--;
        }
        $body .= $ch;
    }
    return ($body, undef);
}

# ---------------------------------------------------------------------------
# Variable access bookkeeping
# ---------------------------------------------------------------------------

# The id of a variable at this point in the file.  Lexical declarations in
# enclosing blocks win, innermost first; otherwise the name is a package
# variable belonging to the file (and package).  `package_only` forces that
# second behaviour, for `our` and `local`.
sub _vid {
    my ($self, $name, %opt) = @_;
    my $line = $opt{line};
    my $pkg  = $self->{pkg} // 'main';

    # $Foo::cmd and $cmd under `package Foo` are the same package variable:
    # an explicit package on the name overrides the current one, and the
    # stored name loses its qualification.
    my ($base, $qual_pkg) = _qualified_name($name);
    if (defined $base) {
        $name = $base;
        $pkg  = $qual_pkg;
    }
    elsif (!$opt{package_only} && !_is_global_name($name)) {
        for my $scope (reverse @{ $self->{scopes} || [] }) {
            my $entry = $scope->{vars}{$name} or next;
            next if defined $line && defined $entry->{line} && $entry->{line} > $line;
            # `our $x` aliases the current package's $x only: after a
            # `package Bar;` the same name is $Bar::x, a different variable.
            # Lexicals carry no package and stay visible across package lines.
            next if defined $entry->{pkg}
                && $entry->{pkg} ne $pkg;
            return $entry->{var};
        }
    }

    my $file_node = $self->{scopes}[0]{node} // 0;
    return $self->{db}->variable_id($name,
        file    => $self->{file_id},
        package => $pkg,
        scope   => $file_node,
        kind    => 'package');
}

# Split a package-qualified symbol, $Foo::cmd or $::cmd, into the bare name
# and the package it belongs to.
sub _qualified_name {
    my ($name) = @_;
    return () unless defined $name
        && $name =~ /^([\$@%*])(::|(?:[A-Za-z_]\w*::)+)([A-Za-z_]\w*)$/;
    my ($sigil, $prefix, $base) = ($1, $2, $3);
    my $pkg = $prefix eq '::' ? 'main' : substr($prefix, 0, -2);
    return ($sigil . $base, $pkg);
}

# Punctuation variables ($_, $1, $!, $^W) and package globals such as %ENV are
# never lexicals, so they always resolve at file scope.
sub _is_global_name {
    my ($name) = @_;
    return 1 if $name =~ /^[\$\@\%\*]\W/;
    return 1 if $name =~ /::/;
    return 0;
}

sub _var_ref {
    my ($self, $sym, $parent, $ctx, $handle, $mode) = @_;
    my $name = eval { $sym->content } // '';
    my ($line, $col) = _line_col($sym);

    my $node = $self->_node('Variable', $sym,
        parent => $parent, name => $name,
        value => $name . (defined $handle ? $handle : ''),
        line => $line, col => $col);

    # `&Foo::bar` is a subroutine reference, not a variable: it keeps its AST
    # node (the source text is still part of the tree) but no Variable row.
    return ($node, undef) if $name =~ /^&/;

    my $vid = $self->_vid($name, line => $line);
    $self->_var_access($vid, $node, $sym, $ctx, $handle, $mode, $line, $col);
    return ($node, $vid);
}

sub _var_access {
    my ($self, $vid, $node, $sym, $ctx, $handle, $mode, $line, $col) = @_;
    ($line, $col) = _line_col($sym) if !defined $line && $sym;
    $self->{db}->insert('var_accesses', {
        var => $vid, node => $node, sub => $ctx->{sub},
        file => $self->{file_id}, line => $line, col => $col,
        mode => $mode, handle => $handle,
    });
    $self->{counts}{var_accesses}++;
    return 1;
}

sub _refs {
    my ($self, $owner_kind, $owner_id, $refs) = @_;
    my %seen;
    for my $ref (@{ $refs || [] }) {
        my ($vid, $node, $kind) = ref $ref eq 'HASH'
            ? ($ref->{var}, $ref->{node}, $ref->{kind} // 'variable')
            : ($ref, undef, 'variable');
        next unless defined $vid;
        next if $seen{ join(':', $vid, defined $node ? $node : '', $kind) }++;
        $self->{db}->insert('expr_refs', {
            owner_kind => $owner_kind, owner_id => $owner_id, var => $vid,
            node => $node, kind => $kind,
        });
    }
    return 1;
}

# ---------------------------------------------------------------------------
# Finish
# ---------------------------------------------------------------------------

sub _finish {
    my ($self) = @_;
    my $db = $self->{db};
    my $c = $self->{counts};
    for my $pair (
        [files => $c->{files} // 0],
        [lines => $c->{lines} // 0],
        [nodes => $c->{nodes} // 0],
        [subs => $c->{subs} // 0],
        [calls => $c->{calls} // 0],
        [strings => $c->{strings} // 0],
        [regexes => $c->{regexes} // 0],
        [assignments => $c->{assignments} // 0],
        [varAccesses => $c->{var_accesses} // 0],
        [sources => $c->{sources} // 0],
        [sinks => $c->{sinks} // 0],
        [parseFailures => $c->{parse_failures} // 0],
        [includes => $c->{includes} // 0],
    ) {
        $db->set_metric($pair->[0], $pair->[1]);
    }
    return 1;
}

# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------

sub _find_assign_op {
    my ($els) = @_;
    for my $i (0 .. $#$els) {
        my $el = $els->[$i];
        next unless $el->isa('PPI::Token::Operator');
        return $i if $ASSIGN_OP{ $el->content };
    }
    return undef;
}

sub _slurp {
    my ($path) = @_;
    open my $fh, '<', $path or return undef;
    binmode $fh;
    local $/;
    my $text = <$fh>;
    close $fh;
    return $text;
}

sub _relative {
    my ($path, $root) = @_;
    return $path unless defined $root && length $root;
    my $p = File::Spec->rel2abs($path);
    my $r = File::Spec->rel2abs($root);
    $r .= '/' unless $r =~ m{/$};
    if (index($p, $r) == 0) {
        return substr($p, length $r);
    }
    return $path;
}

1;
