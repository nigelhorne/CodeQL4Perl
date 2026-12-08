package CodeQL4Perl::CLI;

# The command line interface, shaped like the CodeQL CLI:
#
#   codeql4perl database create <db> --source-root <dir>
#   codeql4perl database analyze <db> [--format sarif|text|csv|json]
#   codeql4perl query run <query.ql> --database <db>
#   codeql4perl query list
#   codeql4perl database print-schema <db>
#   codeql4perl database print-ast <file>

use strict;
use warnings;

use Getopt::Long qw(GetOptionsFromArray);
use File::Find ();
use JSON::PP ();
use File::Spec;
use File::Temp ();

use CodeQL4Perl;
use CodeQL4Perl::Database;
use CodeQL4Perl::Extractor;
use CodeQL4Perl::Taint;
use CodeQL4Perl::Engine;
use CodeQL4Perl::Output;
use CodeQL4Perl::Schema;
use CodeQL4Perl::QL;

our $VERSION = '1.0.0';

our @PERL_EXTENSIONS = qw(.pl .pm .t .PL .psgi .cgi);

our %SKIP_DIR = map { $_ => 1 }
    qw(.git .svn .hg blib local node_modules cover_db _build .build);

sub run {
    my ($class, @argv) = @_;

    my $command = shift @argv;
    $command = 'help' unless defined $command && length $command;

    my %dispatch = (
        version   => \&cmd_version,
        help      => \&cmd_help,
        database  => \&cmd_database,
        query     => \&cmd_query,
        analyze   => \&cmd_analyze,
        create    => \&cmd_create,
    );

    my $sub = $dispatch{$command};
    unless ($sub) {
        print STDERR "codeql4perl: unknown command '$command'\n\n";
        print STDERR $class->help_text;
        return 2;
    }

    my $status = eval { $sub->($class, @argv) };
    if ($@) {
        my $error = $@;
        $error =~ s/\s+$//;
        print STDERR "codeql4perl: $error\n";
        return 1;
    }
    return $status // 0;
}

# ---------------------------------------------------------------------------
# Help
# ---------------------------------------------------------------------------

sub help_text {
    return <<'HELP';
CodeQL4Perl - CodeQL-style static analysis for Perl

Usage:
  codeql4perl database create <db> --source-root <dir> [options]
  codeql4perl database analyze <db> [options]
  codeql4perl query run <query.ql> --database <db> [options]
  codeql4perl query list [--search-path <dir>]...
  codeql4perl database print-schema <db>
  codeql4perl database print-ast <file>
  codeql4perl version

database create options:
  -s, --source-root <dir>   Root of the Perl source tree (default: .)
  -o, --output <dir>        Database directory (alternative to positional <db>)
      --include <regex>     Only analyse files matching the regex (repeatable)
      --exclude <regex>     Skip files matching the regex (repeatable)
      --overwrite           Replace an existing database
      --no-taint            Skip the taint analysis pass
      --quiet               Do not print the summary

database analyze options:
      --format <fmt>        text (default), csv, json or sarif
  -o, --output <file>       Write results to a file instead of stdout
      --query <id|path>     Run one query (repeatable); default is the security pack
      --search-path <dir>   Additional directory of .ql queries (repeatable)
      --list-queries        List the queries that would run
      --min-severity <sev>  Only report results at or above this severity
      --baseline <file>     Only report findings absent from an earlier SARIF log
      --fail-on-findings    Exit with status 1 when results are found

query run options:
  -d, --database <db>       Database directory
      --format <fmt>        text (default), csv, json or sarif
  -o, --output <file>       Write results to a file

Examples:
  codeql4perl database create perl-db --source-root lib
  codeql4perl database analyze perl-db --format sarif -o results.sarif
  codeql4perl query run ql/perl/security/CommandInjection.ql -d perl-db
  codeql4perl database print-schema perl-db
HELP
}

sub cmd_help {
    my ($class, @argv) = @_;
    print $class->help_text;
    return 0;
}

sub cmd_version {
    print "CodeQL4Perl $CodeQL4Perl::VERSION\n";
    return 0;
}

# ---------------------------------------------------------------------------
# database
# ---------------------------------------------------------------------------

sub cmd_database {
    my ($class, @argv) = @_;
    my $sub = shift @argv;
    $sub = 'help' unless defined $sub;

    return $class->cmd_create(@argv)   if $sub eq 'create';
    return $class->cmd_analyze(@argv)  if $sub eq 'analyze' or $sub eq 'analyse';
    return $class->cmd_print_schema(@argv) if $sub eq 'print-schema';
    return $class->cmd_print_ast(@argv)    if $sub eq 'print-ast';

    print STDERR "codeql4perl database: unknown subcommand '$sub'\n";
    print STDERR "expected create, analyze, print-schema or print-ast\n";
    return 2;
}

sub cmd_create {
    my ($class, @argv) = @_;

    my %opt;
    GetOptionsFromArray(\@argv, \%opt,
        'source-root|s=s', 'output|o=s', 'overwrite', 'include=s@',
        'exclude=s@', 'language=s', 'quiet', 'no-taint', 'help')
        or return 2;

    return $class->cmd_help if $opt{help};

    my $dbdir = shift @argv;
    $dbdir = $opt{output} unless defined $dbdir;
    die "database create: no database directory given (see --help)\n"
        unless defined $dbdir && length $dbdir;
    die "database create: unexpected argument(s): @argv\n" if @argv;

    my $root = $opt{'source-root'} // '.';
    die "database create: source root '$root' is not a directory\n"
        unless -d $root;

    my @files = $class->discover_files($root, \%opt);
    print STDERR "codeql4perl: found " . scalar(@files) . " Perl file(s) in $root\n"
        unless $opt{quiet};
    die "database create: no Perl files found under '$root'\n" unless @files;

    my $db = CodeQL4Perl::Database->create($dbdir,
        overwrite  => $opt{overwrite},
        source_root => $root);

    my $extractor = CodeQL4Perl::Extractor->new(db => $db);
    $db->begin;
    $extractor->extract_tree($root, @files);
    $db->commit;

    for my $message (@{ $extractor->log_messages }) {
        print STDERR "codeql4perl: $message\n";
    }

    my $flows = 0;
    unless ($opt{'no-taint'}) {
        my $taint = CodeQL4Perl::Taint->new(db => $db);
        $flows = $taint->run;
    }

    $db->update_metadata;

    unless ($opt{quiet}) {
        my $stats = $db->stats;
        print "Created CodeQL4Perl database at $dbdir\n";
        printf "  %-18s %s\n", $_, $stats->{$_} // 0
            for qw(files lines nodes subs calls strings taint_flows);
        printf "  %-18s %s\n", 'taint sources', $db->get_metric('sources') // 0;
        printf "  %-18s %s\n", 'taint sinks', $db->get_metric('sinks') // 0;
    }

    $db->finish;
    return 0;
}

sub cmd_analyze {
    my ($class, @argv) = @_;

    my %opt;
    GetOptionsFromArray(\@argv, \%opt,
        'database|d=s', 'format=s', 'output|o=s', 'query=s@',
        'search-path=s@', 'list-queries', 'min-severity=s',
        'baseline=s', 'fail-on-findings', 'no-taint', 'help')
        or return 2;

    return $class->cmd_help if $opt{help};

    my $dbdir = shift @argv;
    $dbdir = $opt{database} unless defined $dbdir;
    die "database analyze: no database directory given (see --help)\n"
        unless defined $dbdir && length $dbdir;

    my $db = CodeQL4Perl::Database->open($dbdir, writable => 1);
    my $status = $class->_analyze($db, \%opt, $opt{format} // 'text');
    $db->finish;
    return $status;
}

sub cmd_query {
    my ($class, @argv) = @_;
    my $sub = shift @argv;
    $sub = 'help' unless defined $sub;

    if ($sub eq 'run') {
        my %opt;
        GetOptionsFromArray(\@argv, \%opt,
            'database|d=s', 'format=s', 'output|o=s', 'no-taint', 'help')
            or return 2;
        return $class->cmd_help if $opt{help};

        my $query_file = shift @argv;
        die "query run: no query file given\n" unless defined $query_file;
        my $dbdir = $opt{database};
        die "query run: no --database given\n" unless defined $dbdir;

        my $db = CodeQL4Perl::Database->open($dbdir, writable => 1);
        my $engine = CodeQL4Perl::Engine->new(db => $db);

        unless ($opt{'no-taint'}) {
            CodeQL4Perl::Taint->new(db => $db)->run;
        }

        my $query = CodeQL4Perl::QL->parse_file($query_file);
        my $result = $engine->run_query($query);
        my $text = CodeQL4Perl::Output->format($opt{format} // 'text', [$result]);
        $class->_emit($text, $opt{output});
        $db->finish;
        return 0;
    }

    if ($sub eq 'list') {
        my %opt;
        GetOptionsFromArray(\@argv, \%opt, 'search-path=s@', 'format=s')
            or return 2;
        my @dirs = (@{ $opt{'search-path'} || [] }, @{ $class->default_pack_dirs });
        my $engine = CodeQL4Perl::Engine->new(db => undef);
        my $files = $engine->pack_queries(@dirs);
        for my $file (@$files) {
            my $q = CodeQL4Perl::QL->parse_file($file);
            printf "%-32s %-9s %s\n", $q->{meta}{id}, $q->{meta}{severity}, $q->{meta}{name};
        }
        return 0;
    }

    print STDERR "codeql4perl query: unknown subcommand '$sub' (expected run or list)\n";
    return 2;
}

sub cmd_print_schema {
    my ($class, @argv) = @_;
    my $dbdir = shift @argv;
    die "database print-schema: no database directory given\n"
        unless defined $dbdir;

    my $db = CodeQL4Perl::Database->open($dbdir);
    print "Relations in $dbdir\n\n";
    for my $relation (@{ CodeQL4Perl::Schema::relations() }) {
        my $cols = $db->columns($relation);
        printf "%-14s %s\n", $relation, CodeQL4Perl::Schema::relation_doc($relation);
        print  "               columns: " . join(', ', @$cols) . "\n\n";
    }
    $db->finish;
    return 0;
}

sub cmd_print_ast {
    my ($class, @argv) = @_;
    my $file = shift @argv;
    die "database print-ast: no file given\n" unless defined $file;
    die "database print-ast: no such file: $file\n" unless -f $file;

    my $tmp = File::Temp->newdir(TEMPLATE => 'q4p-ast-XXXXXX', CLEANUP => 1);
    my $db = CodeQL4Perl::Database->create("$tmp", overwrite => 1);
    my $extractor = CodeQL4Perl::Extractor->new(db => $db);
    $db->begin;
    $extractor->extract_file($file, $file);
    $db->commit;

    my $rows = $db->rows('nodes',
        [qw(id parent kind name value line col)], order => 'id');
    my %children;
    for my $row (@$rows) {
        push @{ $children{ $row->{parent} // 0 } }, $row;
    }

    printf "%-6s %-18s %-18s %s\n", 'LINE', 'KIND', 'NAME', 'VALUE';
    my $walk;
    $walk = sub {
        my ($node, $depth) = @_;
        my $label = $node->{name} // '';
        my $value = $node->{value} // '';
        $value = substr($value, 0, 60) . '...' if length $value > 60;
        printf "%-6s %s%-18s %-18s %s\n",
            $node->{line} // '', ('  ' x $depth), $node->{kind}, $label, $value;
        $walk->($_, $depth + 1) for @{ $children{ $node->{id} } || [] };
    };
    $walk->($_, 0) for @{ $children{0} || [] };

    $db->finish;
    return 0;
}

# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

sub _analyze {
    my ($class, $db, $opt, $format) = @_;

    unless ($opt->{'no-taint'}) {
        CodeQL4Perl::Taint->new(db => $db)->run;
    }

    my $engine = CodeQL4Perl::Engine->new(db => $db);
    my @pack_dirs = (@{ $opt->{'search-path'} || [] },
        @{ $class->default_pack_dirs });

    my @query_files;
    if ($opt->{query} && @{ $opt->{query} }) {
        for my $spec (@{ $opt->{query} }) {
            my $path = $engine->resolve_query($spec, \@pack_dirs);
            die "no query found for '$spec'\n" unless defined $path;
            push @query_files, $path;
        }
    }
    else {
        @query_files = @{ $engine->pack_queries(@pack_dirs) };
    }

    die "no queries found (looked in " . join(', ', @pack_dirs) . ")\n"
        unless @query_files;

    my $queries = $engine->load_queries(@query_files);

    if ($opt->{'list-queries'}) {
        for my $query (@$queries) {
            printf "%-34s %-8s %s\n",
                $query->{meta}{id}, $query->{meta}{severity}, $query->{meta}{name};
        }
        return 0;
    }

    my $results = $engine->run_queries($queries);

    if (my $min = $opt->{'min-severity'}) {
        my %rank = (error => 3, warning => 2, note => 1, recommendation => 1);
        die "unknown severity '$min' (expected error, warning or note)\n"
            unless $rank{$min};
        $results = [
            grep { ($rank{ $_->{meta}{severity} } // 0) >= $rank{$min} } @$results
        ];
    }

    my $baseline = defined $opt->{baseline}
        ? $class->_load_baseline($opt->{baseline})
        : undef;

    my $text = CodeQL4Perl::Output->format($format, $results,
        baseline => $baseline);
    $class->_emit($text, $opt->{output});

    my $found = 0;
    $found += scalar @{ $_->{rows} }
        for grep { ($_->{meta}{kind} // 'problem') ne 'metric' } @$results;
    print STDERR "codeql4perl: $found result(s) from " . scalar(@$results) . " query/queries\n"
        unless $opt->{output};

    return ($opt->{'fail-on-findings'} && $found) ? 1 : 0;
}

# The fingerprints CodeQL4Perl wrote into an earlier SARIF log.
sub _load_baseline {
    my ($class, $path) = @_;

    open my $fh, '<', $path
        or die "cannot read baseline '$path': $!\n";
    local $/;
    my $text = <$fh>;
    close $fh;

    my $data = eval { JSON::PP->new->utf8->decode($text) };
    die "cannot parse baseline '$path': " . ($@ || 'not a SARIF log') . "\n"
        unless ref $data eq 'HASH' && ref $data->{runs} eq 'ARRAY';

    my %fingerprints;
    my %locations;
    for my $run (@{ $data->{runs} }) {
        next unless ref $run eq 'HASH';
        for my $result (@{ $run->{results} || [] }) {
            next unless ref $result eq 'HASH';
            my $partial = $result->{partialFingerprints};
            if (ref $partial eq 'HASH') {
                my $fingerprint = $partial->{'codeql4perl/v1'};
                $fingerprints{$fingerprint} = 1 if defined $fingerprint;
            }
            # The place, and the messages the baseline reported there.  A
            # result whose dataflow witness has changed since the baseline was
            # written occupies the same place with a different message; an
            # identical message there is a duplicate the baseline already
            # counts by occurrence, so the fingerprint decides it.
            my $place = $result->{locations} && ref $result->{locations} eq 'ARRAY'
                ? $result->{locations}[0]{physicalLocation} : undef;
            next unless ref $place eq 'HASH';
            my $key = CodeQL4Perl::Output->baseline_location_key(
                $result->{ruleId},
                {   file => $place->{artifactLocation}{uri},
                    line => $place->{region}{startLine},
                    col  => $place->{region}{startColumn} });
            next unless defined $key;
            my $message = $result->{message}{text};
            $locations{$key}{$message} = 1 if defined $message;
        }
    }
    return { fingerprints => \%fingerprints, locations => \%locations };
}

sub _emit {
    my ($class, $text, $output) = @_;
    if (defined $output) {
        open my $fh, '>', $output or die "cannot write $output: $!\n";
        print {$fh} $text;
        close $fh;
        return 1;
    }
    print $text;
    return 1;
}

# ---------------------------------------------------------------------------
# Source discovery and configuration
# ---------------------------------------------------------------------------

sub install_root {
    my ($class) = @_;
    my $module = $INC{'CodeQL4Perl.pm'} or return '.';
    require File::Basename;
    my $lib = File::Basename::dirname(File::Spec->rel2abs($module));
    return File::Basename::dirname($lib);
}

sub default_pack_dirs {
    my ($class) = @_;
    my $root = $class->install_root;
    return [
        File::Spec->catdir($root, 'ql', 'perl', 'security'),
        File::Spec->catdir($root, 'ql', 'perl'),
    ];
}

# Find Perl files under $root honouring --include/--exclude.
sub discover_files {
    my ($class, $root, $opt) = @_;
    $opt ||= {};
    my @files;

    my @include = map { qr/$_/ } @{ $opt->{include} || [] };
    my @exclude = map { qr/$_/ } @{ $opt->{exclude} || [] };

    my $abs_root = File::Spec->rel2abs($root);

    File::Find::find({
        no_chdir => 1,
        wanted   => sub {
            my $path = $File::Find::name;
            my $base = (File::Spec->splitpath($path))[2] // '';

            if (-d $path) {
                # A directory we cannot read is skipped: File::Find would
                # otherwise warn once per unreadable directory (system temp
                # dirs, another user's build tree) and carry on anyway.
                $File::Find::prune = 1
                    if $SKIP_DIR{$base} || !-r $path || !-x $path;
                return;
            }
            return unless -f _;
            return if -l $path;

            my $is_perl = 0;
            for my $ext (@PERL_EXTENSIONS) {
                if ($base =~ /\Q$ext\E$/i) { $is_perl = 1; last }
            }
            if (!$is_perl) {
                # Extensionless scripts with a Perl shebang.
                if (open my $fh, '<', $path) {
                    my $first = <$fh>;
                    close $fh;
                    $is_perl = 1 if defined $first && $first =~ /^#!.*\bperl\b/;
                }
            }
            return unless $is_perl;

            if (@include) {
                my $ok = 0;
                for my $re (@include) { $ok = 1 if $path =~ $re }
                return unless $ok;
            }
            for my $re (@exclude) {
                return if $path =~ $re;
            }

            push @files, $path;
        },
    }, $abs_root);

    return sort @files;
}

1;
