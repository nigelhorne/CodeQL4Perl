package CodeQL4Perl::Database;

# Creation, writing and reading of a CodeQL4Perl database.
#
# A database is a directory laid out like a CodeQL database:
#
#   <db>/codeql-database.yml
#   <db>/db-perl/perl.db        <- the SQLite fact store
#   <db>/src/...                <- optional copy of the source
#   <db>/log/                   <- extractor log
#
# The facts themselves are ordinary relational tables (see
# CodeQL4Perl::Schema); queries are compiled to SQL and evaluated by SQLite.

use strict;
use warnings;

use DBI;
use File::Basename qw(dirname);
use File::Path qw(make_path);
use File::Spec;
use Cwd qw(abs_path);

use CodeQL4Perl::Schema;

our $VERSION = '1.0.0';

# Bump when the DDL in CodeQL4Perl::Schema changes.  open() refuses a database
# built by an older schema, so a missing column is reported here with the fix
# instead of surfacing later as a raw SQL error.
our $SCHEMA_VERSION = '1.1';

our $DB_SUBDIR   = 'db-perl';
our $DB_FILENAME = 'perl.db';

sub db_file {
    my ($class, $dir) = @_;
    return File::Spec->catfile($dir, $DB_SUBDIR, $DB_FILENAME);
}

sub metadata_file {
    my ($class, $dir) = @_;
    return File::Spec->catfile($dir, 'codeql-database.yml');
}

# ---------------------------------------------------------------------------
# Creation
# ---------------------------------------------------------------------------

sub create {
    my ($class, $dir, %opt) = @_;

    my $abs = File::Spec->rel2abs($dir);
    if (-d $abs && !$opt{overwrite}) {
        die "database directory already exists: $dir (use --overwrite to replace it)\n";
    }
    if (-d $abs && $opt{overwrite}) {
        require File::Path;
        File::Path::remove_tree($abs);
    }

    make_path(File::Spec->catdir($abs, $DB_SUBDIR));
    make_path(File::Spec->catdir($abs, 'log'));

    my $file = $class->db_file($abs);
    unlink $file if -e $file;

    my $dbh = DBI->connect("dbi:SQLite:dbname=$file", '', '', {
        RaiseError        => 1,
        PrintError        => 0,
        AutoCommit        => 1,
        sqlite_see_if_its_a_number => 1,
    }) or die "cannot create database $file: " . DBI->errstr . "\n";

    $dbh->do('PRAGMA journal_mode = MEMORY');
    $dbh->do('PRAGMA synchronous = OFF');
    $dbh->do('PRAGMA foreign_keys = OFF');

    my $self = bless {
        dir      => $abs,
        dbh      => $dbh,
        file     => $file,
        stmt     => {},
        file_ids => {},
        var_ids  => {},
        packages => [],
    }, $class;

    $self->_create_schema;
    $self->_write_metadata(%opt);
    $self->_register_functions;
    return $self;
}

sub _create_schema {
    my ($self) = @_;
    my $dbh = $self->{dbh};
    $dbh->begin_work;
    for my $ddl (@CodeQL4Perl::Schema::TABLES, @CodeQL4Perl::Schema::INDEXES,
                 @CodeQL4Perl::Schema::VIEWS) {
        $dbh->do($ddl);
    }
    $dbh->commit;
    return 1;
}

sub _write_metadata {
    my ($self, %opt) = @_;
    my $version = $CodeQL4Perl::VERSION || $VERSION;
    my $now = _now();
    my @lines;
    push @lines, '---';
    push @lines, 'primaryLanguage: perl';
    push @lines, 'language: perl';
    push @lines, "schemaVersion: $SCHEMA_VERSION";
    push @lines, "creationMetadata:";
    push @lines, "  extractor: codeql4perl/$version";
    push @lines, "  extractorVersion: $version";
    push @lines, "  createdAt: $now";
    push @lines, "  sourceRoot: " . _yaml_scalar($opt{source_root} // '.');
    push @lines, "  fileCount: 0";
    push @lines, "  linesOfCode: 0";
    push @lines, "databasePath: $DB_SUBDIR/$DB_FILENAME";
    push @lines, "cliVersion: $version";
    push @lines, '';
    _write_file($self->metadata_file($self->{dir}), join("\n", @lines));
    return 1;
}

sub update_metadata {
    my ($self) = @_;
    my $file = $self->metadata_file($self->{dir});
    my $text = eval { _slurp($file) };
    return 1 unless defined $text;
    my $files = $self->{file_count} // 0;
    my $loc   = $self->{loc} // 0;
    $text =~ s/fileCount: \d+/fileCount: $files/;
    $text =~ s/linesOfCode: \d+/linesOfCode: $loc/;
    _write_file($file, $text);
    return 1;
}

# ---------------------------------------------------------------------------
# Opening an existing database
# ---------------------------------------------------------------------------

sub open {
    my ($class, $dir, %opt) = @_;

    my $abs = File::Spec->rel2abs($dir);
    die "no such database: $dir\n" unless -d $abs;
    my $file = $class->db_file($abs);
    die "no CodeQL4Perl database at $dir (missing $DB_SUBDIR/$DB_FILENAME)\n"
        unless -e $file;

    my $dbh = DBI->connect("dbi:SQLite:dbname=$file", '', '', {
        RaiseError        => 1,
        PrintError        => 0,
        AutoCommit        => 1,
        sqlite_see_if_its_a_number => 1,
        ReadOnly          => $opt{writable} ? 0 : 1,
    }) or die "cannot open database $file: " . DBI->errstr . "\n";

    my $self = bless {
        dir  => $abs,
        dbh  => $dbh,
        file => $file,
        stmt => {},
    }, $class;

    $self->_register_functions;
    $self->_check_schema_version;
    $self->_check_schema_columns;
    return $self;
}

sub dbh { $_[0]->{dbh} }
sub dir { $_[0]->{dir} }

# A database records the schema it was built with.  Reading an older one would
# fail later with a raw "no such column" from whichever SELECT missed a new
# column, so refuse it here and say how to fix it.
sub _check_schema_version {
    my ($self) = @_;

    my $file = $self->metadata_file($self->{dir});
    my $text = -e $file ? eval { _slurp($file) } : undef;
    my ($stored) = defined $text ? $text =~ /^schemaVersion:\s*(\S+)/m : ();

    return 1 if defined $stored && $stored eq $SCHEMA_VERSION;

    my $found = defined $stored ? "schemaVersion $stored" : 'no schemaVersion';
    $self->_die_out_of_date($found);
}

# The recorded version catches a database built by an older extractor.  A
# database can also be copied or edited while still claiming that version, so
# check the columns themselves against the DDL this build creates.
sub _check_schema_columns {
    my ($self) = @_;
    my $dbh = $self->{dbh};

    for my $table (CodeQL4Perl::Schema->expected_columns) {
        my ($name, $columns) = @$table;
        my $rows = $dbh->selectall_arrayref("PRAGMA table_info($name)");
        $self->_die_out_of_date("table $name is missing") unless @$rows;

        my %present = map { $_->[1] => 1 } @$rows;
        my @missing = grep { !$present{$_} } @$columns;
        next unless @missing;
        $self->_die_out_of_date(
            "table $name is missing column " . join(', ', @missing));
    }
    return 1;
}

sub _die_out_of_date {
    my ($self, $reason) = @_;
    die "database schema is out of date ($reason, this build needs "
      . "$SCHEMA_VERSION); recreate the database with: "
      . "codeql4perl database create $self->{dir} --overwrite\n";
}

# SQL helpers used by the query language: regular expression matching and
# string predicates.  Registered per connection.
sub _register_functions {
    my ($self) = @_;
    my $dbh = $self->{dbh};
    return 1 unless $dbh->can('sqlite_create_function');

    my %regex;
    my $compile = sub {
        my ($pattern) = @_;
        return $regex{$pattern} if exists $regex{$pattern};
        my $re = eval { qr/$pattern/ };
        return $regex{$pattern} = $re;
    };

    $dbh->sqlite_create_function('q4p_matches', 2, sub {
        my ($text, $pattern) = @_;
        return undef unless defined $text && defined $pattern;
        my $re = $compile->($pattern) or return 0;
        return $text =~ $re ? 1 : 0;
    });

    $dbh->sqlite_create_function('q4p_contains', 2, sub {
        my ($text, $needle) = @_;
        return undef unless defined $text && defined $needle;
        return index($text, $needle) >= 0 ? 1 : 0;
    });

    $dbh->sqlite_create_function('q4p_startsWith', 2, sub {
        my ($text, $prefix) = @_;
        return undef unless defined $text && defined $prefix;
        return index($text, $prefix) == 0 ? 1 : 0;
    });

    $dbh->sqlite_create_function('q4p_endsWith', 2, sub {
        my ($text, $suffix) = @_;
        return undef unless defined $text && defined $suffix;
        my $len = length $suffix;
        return 0 if $len > length $text;
        return substr($text, -$len) eq $suffix ? 1 : 0;
    });

    return 1;
}

# ---------------------------------------------------------------------------
# Writing facts
# ---------------------------------------------------------------------------

sub begin  { my $s = shift; $s->{dbh}->begin_work }
sub commit { my $s = shift; $s->{dbh}->commit }

sub _stmt {
    my ($self, $sql) = @_;
    return $self->{stmt}{$sql} ||= $self->{dbh}->prepare($sql);
}

sub insert {
    my ($self, $table, $row) = @_;
    my @cols = sort keys %$row;
    my $sql = "INSERT INTO $table (" . join(',', @cols) . ") VALUES ("
            . join(',', ('?') x @cols) . ")";
    my $sth = $self->_stmt($sql);
    $sth->execute(map { $row->{$_} } @cols);
    return $self->{dbh}->last_insert_id(undef, undef, $table, undef);
}

sub insert_many {
    my ($self, $table, $cols, $rows) = @_;
    return 0 unless @$rows;
    my $sql = "INSERT INTO $table (" . join(',', @$cols) . ") VALUES ("
            . join(',', ('?') x @$cols) . ")";
    my $sth = $self->_stmt($sql);
    $sth->execute(@$_) for @$rows;
    return scalar @$rows;
}

sub set_metric {
    my ($self, $name, $value) = @_;
    $self->{dbh}->do('INSERT OR REPLACE INTO metrics (name, value) VALUES (?, ?)',
        undef, $name, "$value");
    return 1;
}

sub get_metric {
    my ($self, $name) = @_;
    return $self->value('metrics', 'value', where => { name => $name });
}

# Stable ids for files and variables, so the extractor can deduplicate.
sub file_id {
    my ($self, $path) = @_;
    my $ids = $self->{file_ids};
    return $ids->{$path} if exists $ids->{$path};
    $self->{dbh}->do('INSERT OR IGNORE INTO files (path) VALUES (?)', undef, $path);
    return $ids->{$path} = $self->value('files', 'id', where => { path => $path });
}

# Variables are identified by their lexical scope: `scope` is the node of the
# block (or sub body, or file) the variable belongs to, so two `my $x` in
# different blocks are different variables even though they share a name.
# Package variables live at file scope and are separated by package.
sub variable_id {
    my ($self, $name, %opt) = @_;
    my $file  = $opt{file} // 0;
    my $scope = defined $opt{scope} ? $opt{scope} : 0;
    my $pkg   = defined $opt{package} ? $opt{package} : 'main';
    my $kind  = $opt{kind} // ($scope ? 'lexical' : 'package');

    my $key = join("\0", $file, $scope, $pkg, $name);
    my $ids = $self->{var_ids};
    return $ids->{$key} if exists $ids->{$key};

    my $id = $self->value('variables', 'id',
        where => { name => $name, scope => $scope, package => $pkg },
        order => 'id');
    return $ids->{$key} = $id if defined $id;

    return $ids->{$key} = $self->_new_variable($name, $file, $pkg, $scope, $kind);
}

# A declaration always creates a fresh variable, even if the name is already
# used in the same scope (Perl allows a second `my $x` to shadow the first).
sub declare_variable {
    my ($self, $name, %opt) = @_;
    my $file  = $opt{file} // 0;
    my $scope = defined $opt{scope} ? $opt{scope} : 0;
    my $pkg   = defined $opt{package} ? $opt{package} : 'main';
    my $kind  = $opt{kind} // 'lexical';

    my $id = $self->_new_variable($name, $file, $pkg, $scope, $kind);
    $self->{var_ids}{ join("\0", $file, $scope, $pkg, $name) } = $id;
    return $id;
}

sub _new_variable {
    my ($self, $name, $file, $pkg, $scope, $kind) = @_;
    my ($sigil) = $name =~ /^([\$\@\%\*])/;
    my $base = defined $sigil ? substr($name, 1) : $name;
    return $self->insert('variables', {
        name    => $name,
        file    => $file,
        package => $pkg,
        sigil   => $sigil,
        base    => $base,
        scope   => $scope,
        kind    => $kind,
    });
}

# ---------------------------------------------------------------------------
# Reading facts
# ---------------------------------------------------------------------------

sub do {
    my ($self, $sql, @bind) = @_;
    return $self->{dbh}->do($sql, undef, @bind);
}

sub find_variable_id {
    my ($self, $name, %opt) = @_;
    return undef unless defined $name;
    if (defined $opt{file}) {
        my $id = $self->value('variables', 'id',
            where => { name => $name, file => $opt{file} });
        return $id if defined $id;
    }
    return $self->value('variables', 'id', where => { name => $name }, order => 'id');
}

sub clear {
    my ($self, @tables) = @_;
    $self->{dbh}->do("DELETE FROM $_") for @tables;
    return 1;
}

sub node_line {
    my ($self, $node_id) = @_;
    return undef unless defined $node_id;
    return $self->value('nodes', 'line', where => { id => $node_id });
}

sub select_all {
    my ($self, $sql, @bind) = @_;
    my $sth = $self->{dbh}->prepare($sql);
    $sth->execute(@bind);
    return $sth->fetchall_arrayref({});
}

sub select_row {
    my ($self, $sql, @bind) = @_;
    my $sth = $self->{dbh}->prepare($sql);
    $sth->execute(@bind);
    return $sth->fetchrow_hashref;
}

# SQL is written here rather than by the readers.  A caller says which table,
# columns and filter it wants and gets hashrefs back; the statement is built
# and bound in one place.  Only equality filters and IS NOT NULL are offered:
# that is all the fact readers need, and anything more expressive is a query
# (or a named method below) rather than a caller's business.
sub rows {
    my ($self, $table, $columns, %opt) = @_;

    my @columns = map { _identifier($_, 'column name') } @{ $columns || [] };
    die "rows: no columns requested from $table\n" unless @columns;

    my ($sql, $bind) = $self->_select_sql(join(', ', @columns), $table, %opt);
    return $self->select_all($sql, @$bind);
}

# The first matching row, or undef.  `order` decides which one that is.
sub row {
    my ($self, $table, $columns, %opt) = @_;
    $opt{limit} = 1;
    my $rows = $self->rows($table, $columns, %opt);
    return $rows->[0];
}

# One column of the first matching row, or undef.
sub value {
    my ($self, $table, $column, %opt) = @_;
    my $row = $self->row($table, [$column], %opt);
    return $row ? $row->{$column} : undef;
}

sub count {
    my ($self, $table, %opt) = @_;
    my ($sql, $bind) = $self->_select_sql('COUNT(*)', $table, %opt);
    my ($n) = $self->{dbh}->selectrow_array($sql, undef, @$bind);
    return $n // 0;
}

sub sum {
    my ($self, $table, $column, %opt) = @_;
    _identifier($column, 'column name');
    my ($sql, $bind) = $self->_select_sql("SUM($column)", $table, %opt);
    my ($total) = $self->{dbh}->selectrow_array($sql, undef, @$bind);
    return $total // 0;
}

# The columns of a table or view, in the order it declares them.
sub columns {
    my ($self, $relation) = @_;
    my $sth = $self->{dbh}->prepare(
        'SELECT * FROM ' . _identifier($relation, 'relation name') . ' LIMIT 0');
    $sth->execute;
    my @columns = @{ $sth->{NAME} };
    $sth->finish;
    return \@columns;
}

sub _select_sql {
    my ($self, $expr, $table, %opt) = @_;

    my $sql = 'SELECT ' . $expr . ' FROM ' . _identifier($table, 'table name');
    my @where;
    my @bind;

    for my $column (sort keys %{ $opt{where} || {} }) {
        push @where, _identifier($column, 'column name') . ' = ?';
        push @bind, $opt{where}{$column};
    }
    for my $column (@{ $opt{where_not_null} || [] }) {
        push @where, _identifier($column, 'column name') . ' IS NOT NULL';
    }

    $sql .= ' WHERE ' . join(' AND ', @where) if @where;
    $sql .= _order_clause($opt{order});
    $sql .= ' LIMIT ' . int($opt{limit}) if defined $opt{limit};

    return ($sql, \@bind);
}

# Table and column names cannot be bound as parameters, so check them before
# they go into a statement.
sub _identifier {
    my ($name, $what) = @_;
    die "invalid $what '$name'\n"
        unless defined $name && !ref $name && $name =~ /\A[A-Za-z_]\w*\z/;
    return $name;
}

sub _order_clause {
    my ($order) = @_;
    return '' unless defined $order;

    my @parts;
    for my $part (ref $order eq 'ARRAY' ? @$order : ($order)) {
        my ($column, $direction) = $part =~ /\A([A-Za-z_]\w*)(?:\s+(ASC|DESC))?\z/i
            or die "invalid order '$part'\n";
        push @parts, $column . ($direction ? ' ' . uc $direction : '');
    }
    return @parts ? ' ORDER BY ' . join(', ', @parts) : '';
}

# Every call argument with the subroutine that makes the call: a join, so it
# gets a name here rather than a SELECT in the analysis.
sub call_args_with_sub {
    my ($self) = @_;
    return $self->select_all(
        'SELECT a.id, a.call, a.position, a.node, a.value, a.text, a.sanitized,
                a.sanitizes, a.source, a.nested_calls, c.sub AS sub
         FROM call_args a JOIN calls c ON c.id = a.call');
}

sub node_location {
    my ($self, $node_id) = @_;
    return undef unless defined $node_id;
    return $self->select_row(
        'SELECT n.id, n.kind, n.name, n.value, n.line, n.col, n.end_line, n.end_col,
                f.path AS file
         FROM nodes n LEFT JOIN files f ON f.id = n.file WHERE n.id = ?', $node_id);
}

sub node_text {
    my ($self, $node_id) = @_;
    my $row = $self->node_location($node_id) or return '';
    return $row->{value} if defined $row->{value} && length $row->{value};
    return $row->{name} // '';
}

sub stats {
    my ($self) = @_;
    my %stats;
    for my $table (qw(files nodes subs calls variables strings taint_flows)) {
        $stats{$table} = $self->count($table);
    }
    $stats{lines} = $self->sum('files', 'lines');
    return \%stats;
}

sub finish {
    my ($self) = @_;
    $self->{stmt} = {};
    $self->{dbh}->disconnect if $self->{dbh};
    return 1;
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

sub _now {
    my @t = gmtime;
    return sprintf('%04d-%02d-%02dT%02d:%02d:%02dZ',
        $t[5] + 1900, $t[4] + 1, $t[3], $t[2], $t[1], $t[0]);
}

sub _yaml_scalar {
    my ($v) = @_;
    return '~' unless defined $v;
    return $v if $v =~ /^[A-Za-z0-9_.\/-]+$/;
    $v =~ s/\\/\\\\/g;
    $v =~ s/"/\\"/g;
    return qq{"$v"};
}

sub _slurp {
    my ($file) = @_;
    CORE::open my $fh, '<', $file or die "cannot read $file: $!\n";
    local $/;
    my $text = <$fh>;
    CORE::close $fh;
    return $text;
}

sub _write_file {
    my ($file, $text) = @_;
    CORE::open my $fh, '>', $file or die "cannot write $file: $!\n";
    print {$fh} $text;
    CORE::close $fh;
    return 1;
}

1;
