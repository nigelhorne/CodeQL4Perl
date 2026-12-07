use strict;
use warnings;
use Test::More;
use lib 'lib';

use File::Temp ();
use File::Spec;
use DBI ();
use CodeQL4Perl::CLI;

my $perl   = $^X;
my $script = File::Spec->catfile('bin', 'codeql4perl');

sub cli {
    my @args = @_;
    my $cmd = join(' ', map { "'" . $_ . "'" } ($perl, '-Ilib', $script, @args));
    my $out = qx{$cmd 2>&1};
    return ($out, $? >> 8);
}

# --- version -----------------------------------------------------------
{
    my ($out, $status) = cli('version');
    is($status, 0, 'version exits 0');
    like($out, qr/^CodeQL4Perl \d+\.\d+\.\d+/, 'version prints the version');
}

# --- database create ---------------------------------------------------
my $tmp = File::Temp->newdir(CLEANUP => 1);
my $dbdir = "$tmp/perl-db";
{
    my ($out, $status) = cli('database', 'create', $dbdir,
        '--source-root', 't/fixtures');
    is($status, 0, 'database create succeeds');
    like($out, qr/found 3 Perl file\(s\)/, 'reports the file count');
    like($out, qr/Created CodeQL4Perl database/, 'reports the database');
    ok(-f "$dbdir/codeql-database.yml", 'writes codeql-database.yml');
    ok(-f "$dbdir/db-perl/perl.db", 'writes the fact database');

    my ($again) = cli('database', 'create', $dbdir, '--source-root', 't/fixtures');
    like($again, qr/already exists/, 'refuses to overwrite silently');
}

# --- analyze -----------------------------------------------------------
{
    my ($out, $status) = cli('database', 'analyze', $dbdir);
    is($status, 0, 'analyze exits 0 by default');
    like($out, qr/perl\/command-injection/, 'text output names the query');
    like($out, qr/Found \d+ result\(s\)/, 'text output summarises');

    my ($fail, $fail_status) = cli('database', 'analyze', $dbdir, '--fail-on-findings');
    is($fail_status, 1, '--fail-on-findings exits 1 when results are found');

    my ($list) = cli('database', 'analyze', $dbdir, '--list-queries');
    like($list, qr/perl\/sql-injection/, '--list-queries lists the pack');

    my ($one) = cli('database', 'analyze', $dbdir,
        '--query', 'perl/sql-injection', '--format', 'text');
    like($one, qr/perl\/sql-injection/, 'a single query can be selected by id');
    unlike($one, qr/perl\/command-injection/, 'the other queries do not run');

    my $sarif = "$tmp/out.sarif";
    my (undef, $sstatus) = cli('database', 'analyze', $dbdir,
        '--format', 'sarif', '-o', $sarif);
    is($sstatus, 0, 'sarif output succeeds');
    ok(-s $sarif, 'sarif file is written');

    my ($sev) = cli('database', 'analyze', $dbdir, '--min-severity', 'error');
    unlike($sev, qr/warning:/, '--min-severity error hides warnings');
    like($sev, qr/error:/, '--min-severity error keeps errors');
}

# --- query run and query list -----------------------------------------
{
    my ($out, $status) = cli('query', 'run', 't/queries/ShellCalls.ql',
        '-d', $dbdir);
    is($status, 0, 'query run succeeds');
    like($out, qr/example\/shell-calls/, 'query run identifies the query');

    my ($run) = cli('query', 'run', 't/queries/ShellCalls.ql',
        '-d', $dbdir, '--format', 'csv');
    like($run, qr/^c,message$/m, 'query run honours --format');

    my ($list, $lstatus) = cli('query', 'list');
    is($lstatus, 0, 'query list succeeds');
    like($list, qr/perl\/insecure-randomness/, 'query list shows the pack');
}

# --- schema and AST ---------------------------------------------------
{
    my ($schema) = cli('database', 'print-schema', $dbdir);
    like($schema, qr/^TaintFlow/m, 'print-schema lists relations');
    like($schema, qr/columns:/, 'print-schema lists columns');

    my ($ast) = cli('database', 'print-ast', 't/fixtures/clean/secure.pl');
    like($ast, qr/^\d+\s+File/m, 'print-ast shows the AST');
}

# --- error handling ---------------------------------------------------
{
    my ($out, $status) = cli('frobnicate');
    is($status, 2, 'unknown command exits 2');
    like($out, qr/unknown command/, 'unknown command explains itself');

    my ($nodir, $nd) = cli('database', 'analyze', "$tmp/nope");
    is($nd, 1, 'a missing database is an error');
}

# --- stale schema -----------------------------------------------------
# A database built with an older schema is refused with the fix, not a raw
# "no such column" from the first SELECT that misses the new column.
{
    my $old = "$tmp/old-schema-db";
    cli('database', 'create', $old, '--source-root', 't/fixtures/clean', '--quiet');
    my $yml = "$old/codeql-database.yml";
    open my $in, '<', $yml or die "open $yml: $!";
    my $text = do { local $/; <$in> };
    close $in;
    $text =~ s/^schemaVersion:.*$/schemaVersion: 1.0/m
        or die "no schemaVersion in $yml";
    open my $out, '>', $yml or die "open $yml: $!";
    print {$out} $text;
    close $out;

    my ($msg, $status) = cli('database', 'analyze', $old);
    is($status, 1, 'an older schema version is rejected');
    like($msg, qr/schema is out of date/, 'the error explains the schema is old');
    like($msg, qr/recreate the database/, 'the error says how to recreate it');
}

# --- current version, missing column ---------------------------------
# A database can claim the current schema version and still lack a column
# (copied from a build that predates it, or edited).  open() compares the real
# columns with the DDL, so that database is refused with the fix too.
{
    my $db = "$tmp/missing-column-db";
    cli('database', 'create', $db, '--source-root', 't/fixtures/clean', '--quiet');

    my $file = "$db/db-perl/perl.db";
    my $dbh = DBI->connect("dbi:SQLite:dbname=$file", '', '',
        { RaiseError => 1, PrintError => 0 });
    my ($ddl) = $dbh->selectrow_array(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'call_args'");
    $ddl =~ s/^\s*sanitizes\s+TEXT,?\s*$//m
        or die "no sanitizes column in call_args DDL";
    $dbh->do('DROP TABLE call_args');
    $dbh->do($ddl);
    $dbh->disconnect;

    my ($msg, $status) = cli('database', 'analyze', $db);
    is($status, 1, 'a database missing a column is rejected');
    like($msg, qr/schema is out of date/, 'the error explains the schema is wrong');
    like($msg, qr/missing column.*sanitizes/,
        'the error names the missing column');
    like($msg, qr/recreate the database/, 'the error says how to recreate it');
}

# --- clean tree -------------------------------------------------------
{
    my $clean = "$tmp/clean-db";
    cli('database', 'create', $clean, '--source-root', 't/fixtures/clean', '--quiet');
    my ($out, $status) = cli('database', 'analyze', $clean, '--fail-on-findings');
    is($status, 0, 'no findings means --fail-on-findings exits 0');
    like($out, qr/Found 0 result/, 'the clean tree yields no results');
}

done_testing();
