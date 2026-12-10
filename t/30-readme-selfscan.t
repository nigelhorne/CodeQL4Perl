use strict;
use warnings;
use Test::More;
use lib 'lib';

use File::Temp ();
use File::Spec;
use FindBin ();

# The README describes what a scan of lib/ reports: the line count and every
# finding with its location.  It also shows sample database create and
# database analyze output for t/fixtures, and a table of the relations a
# query can use.  This test runs those commands and compares the result with
# the README, so a change in lib/ cannot leave the description stale.

my $root = File::Spec->rel2abs(
    File::Spec->catdir($FindBin::Bin, File::Spec->updir));
chdir $root or die "chdir $root: $!";

my $perl   = $^X;
my $script = File::Spec->catfile('bin', 'codeql4perl');

sub slurp {
    my ($path) = @_;
    open my $fh, '<', $path or die "cannot read $path: $!\n";
    local $/;
    my $text = <$fh>;
    close $fh;
    return $text;
}

sub cli {
    my @args = @_;
    my $cmd = join ' ', map { "'$_'" } ($perl, '-Ilib', $script, @args);
    my $out = qx{$cmd 2>&1};
    return ($out, $? >> 8);
}

my $tmp = File::Temp->newdir(CLEANUP => 1);
my $db  = "$tmp/perl-db";

my ($created, $create_status)
    = cli('database', 'create', $db, '--source-root', 'lib');
is($create_status, 0, 'scanning lib/ succeeds');

my ($lines) = $created =~ /^\s+lines\s+(\d+)\s*$/m;
ok(defined $lines, 'the scan reports a line count');

my ($report) = cli('database', 'analyze', $db);
my @found;
for my $line (split /\n/, $report) {
    next unless $line =~ /^(\S+?\.pm):(\d+):\d+: (?:error|warning|note): /;
    push @found, "$1:$2";
}
@found = sort @found;

my $readme = slurp('README.md');

my ($para) = $readme =~ /(Runs on its own source.*?)(?=\n\n)/s;
ok($para, 'the README describes a self-scan of lib/');

# "extracts 6,555 lines of Perl" -- the figure database create reports.
my ($stated_lines) = ($para // '') =~ /extracts ([\d,]+) lines/;
(my $plain_lines = $stated_lines // '') =~ s/,//g;
is($plain_lines, $lines // '', 'README line count matches the scan');

# "reports three findings" -- the number of results database analyze prints.
my %WORD = (
    no => 0, zero => 0,
    one => 1, two => 2, three => 3, four => 4, five => 5,
    six => 6, seven => 7, eight => 8, nine => 9, ten => 10,
    eleven => 11, twelve => 12,
);

sub word_count {
    my ($text) = @_;
    return undef unless defined $text;
    return $text =~ /^\d+$/ ? $text : $WORD{ lc $text };
}
my ($count_text) = ($para // '') =~ /reports (\w+) findings/;
is(word_count($count_text) // 'none', scalar @found,
    'README finding count matches the scan');

# The findings sentence names each location: "... (`CodeQL4Perl/CLI.pm:407`),
# ... (`CLI.pm:452`), ...".  Prose later in the paragraph cites a location that
# is not a finding, so only this sentence is read.
my ($sentence) = ($para // '') =~ /(reports\b.*?\.)(?=\s|\z)/s;
my @stated;
while (($sentence // '') =~ /`?(?:CodeQL4Perl\/)?([\w.-]+\.pm):(\d+)`?/g) {
    push @stated, "CodeQL4Perl/$1:$2";
}
@stated = sort @stated;

is_deeply(\@stated, \@found,
    'README self-scan findings and locations match the scan')
    or diag("Update the self-scan paragraph in README.md to:\n"
        . "  lines: $lines\n"
        . join('', map { "  $_\n" } @found));

# --- the sample database create block -----------------------------------
# The block shows the output of a scan of t/fixtures, so run that scan and
# compare every line with it.  The "Created ... at" line names a temporary
# path, so only its shape is compared.

my $fixture_db = "$tmp/fixture-db";
my ($fixture_created, $fixture_create_status)
    = cli('database', 'create', $fixture_db, '--source-root', 't/fixtures');
is($fixture_create_status, 0, 'scanning t/fixtures succeeds');

my ($create_sample)
    = $readme =~ /`database create` prints what it extracted:\s*\n\s*```\n(.*?)```/s;
ok(defined $create_sample, 'the README shows database create output');

my %create_lines = map { $_ => 1 } split /\n/, $fixture_created;
my $create_path_line
    = grep { /^Created CodeQL4Perl database at \S+$/ } keys %create_lines;
my @create_drift;
for my $line (split /\n/, $create_sample // '') {
    next if $line eq '';
    if ($line =~ /^Created CodeQL4Perl database at /) {
        push @create_drift, $line unless $create_path_line;
        next;
    }
    push @create_drift, $line unless $create_lines{$line};
}
is_deeply(\@create_drift, [], 'README database create sample matches the scan')
    or diag("The scan of t/fixtures printed:\n$fixture_created");

# --- the sample database analyze block ----------------------------------
# The block elides lines with "..."; every other line must appear exactly in
# the real output, so a changed count, message or summary fails here.

my ($fixture_report) = cli('database', 'analyze', $fixture_db);
my %report_lines = map { $_ => 1 } split /\n/, $fixture_report;

my ($analyze_sample)
    = $readme =~ /followed by one line per finding:\s*\n\s*```\n(.*?)```/s;
ok(defined $analyze_sample, 'the README shows database analyze output');

my @analyze_drift;
for my $line (split /\n/, $analyze_sample // '') {
    next if $line eq '' || $line =~ /^\s*\.\.\.\s*$/;
    push @analyze_drift, $line unless $report_lines{$line};
}
is_deeply(\@analyze_drift, [],
    'README database analyze sample matches the scan')
    or diag("The scan of t/fixtures printed:\n$fixture_report");

# --- the relations table ------------------------------------------------
# Every relation print-schema lists must have a row, and every row must list
# the relation's columns in schema order, apart from id and entity, which the
# README leaves out.

my ($schema_text) = cli('database', 'print-schema', $db);
my %schema_columns;
while ($schema_text =~ /^(\w+)\s{2,}\S.*\n\s+columns:\s*(.+)$/mg) {
    my ($relation, $columns) = ($1, $2);
    my @columns = grep { $_ ne 'id' && $_ ne 'entity' }
        split /\s*,\s*/, $columns;
    $schema_columns{$relation} = \@columns;
}

my ($relations) = $readme =~ /(#### Relations available to queries.*?)(?=\n### )/s;
ok($relations, 'the README has a relations table');

my (%readme_columns, @readme_relations);
while (($relations // '') =~ /^\| `(\w+)` \| (.*?) \|$/mg) {
    my ($relation, $cell) = ($1, $2);
    push @readme_relations, $relation;
    $readme_columns{$relation} = [ $cell =~ /`(\w+)`/g ];
}

is_deeply([ sort @readme_relations ], [ sort keys %schema_columns ],
    'README relations table lists every relation print-schema shows')
    or diag('print-schema shows: ' . join(', ', sort keys %schema_columns));

is_deeply(\%readme_columns, \%schema_columns,
    'README relations table columns match print-schema')
    or diag("print-schema reported:\n$schema_text");

# --- the "What it finds" query table ------------------------------------
# The table lists each query's id, CWE numbers and severity.  Read the QLDoc
# metadata from the query pack and compare it row by row; the Detects column
# is prose and is not checked.

my (%query_meta, @query_ids);
my $finding_query_count = 0;
for my $file (sort glob('ql/perl/security/*.ql')) {
    my ($doc) = slurp($file) =~ /^(.*?\*\/)/s;
    my ($id)  = ($doc // '') =~ /^\s*\*\s*\@id\s+(\S+)/m;
    next unless defined $id;
    my ($severity) = ($doc // '') =~ /^\s*\*\s*\@problem\.severity\s+(\S+)/m;
    my ($kind)     = ($doc // '') =~ /^\s*\*\s*\@kind\s+(\S+)/m;
    my @cwe = sort { $a <=> $b }
        ($doc // '') =~ /external\/cwe\/cwe-(\d+)/g;

    # One file per query, so @query_ids is also the file count.
    $finding_query_count++ unless ($kind // 'problem') eq 'metric';
    push @query_ids, $id;
    $query_meta{$id} = { severity => $severity, cwe => \@cwe };
}
ok(scalar @query_ids, 'the query pack has QLDoc ids');

my ($finds) = $readme =~ /(## What it finds.*?)(?=\n### )/s;
ok($finds, 'the README has a What it finds table');

# Both tables carry the same facts, so one comparison covers each.
sub is_pack_table {
    my ($name, $table) = @_;
    is_deeply([ sort keys %$table ], [ sort @query_ids ],
        "$name lists every query in the pack")
        or diag('the query pack has: ' . join(', ', sort @query_ids));
    is_deeply($table, \%query_meta,
        "$name ids, CWE numbers and severities match the pack")
        or diag('the query pack has: ' . join('\n', map {
            "  $_ -> severity " . ($query_meta{$_}{severity} // '-') . ', CWE '
                . (@{ $query_meta{$_}{cwe} } ? join('/', @{ $query_meta{$_}{cwe} }) : '-')
        } sort keys %query_meta));
}

my %readme_queries;
for my $row (split /\n/, $finds // '') {
    my @cell = split /\s*\|\s*/, $row;
    my ($id) = ($cell[1] // '') =~ /^`([^`]+)`$/;
    next unless defined $id;
    my $cwe = $cell[3] // '';
    my $sev = $cell[4] // '';
    $readme_queries{$id} = {
        severity => $sev eq '-' ? undef : $sev,
        cwe      => [ sort { $a <=> $b } ($cwe eq '-' ? () : $cwe =~ /(\d+)/g) ],
    };
}

is_pack_table('README query table', \%readme_queries);

# The website's Queries page copies the table in HTML.  Compare it with the
# same query pack, so the site cannot go stale either.

my $queries_page = slurp('website/html/queries.html');
my ($site_table) = $queries_page
    =~ /(<table>\s*<caption>Pack\b.*?<\/table>)/s;
ok($site_table, 'the website Queries page has the query table');

my %site_queries;
for my $row (($site_table // '') =~ /<tr>(.*?)<\/tr>/gs) {
    my @cell = $row =~ /<td>(.*?)<\/td>/gs;
    next unless @cell >= 4;
    my ($id_cell, undef, $cwe, $sev) = @cell;
    my ($id) = $id_cell =~ /<code>([^<]+)<\/code>/;
    next unless defined $id;
    for ($cwe, $sev) {
        s/<[^>]+>//g;
        s/&\w+;//g;    # &ndash; stands for "no CWE" or "no severity"
        s/^\s+|\s+$//g;
    }
    $site_queries{$id} = {
        severity => $sev eq '' ? undef : $sev,
        cwe      => [ sort { $a <=> $b } ($cwe =~ /(\d+)/g) ],
    };
}

is_pack_table('website query table', \%site_queries);

# --- query counts -------------------------------------------------------
# Each file in the pack is one query, and only the metric query is not a
# security finding.  The tool's summary line counts both: "... from 11
# query/queries. 10 of 10 security queries reported findings."  The README's
# introduction says "a security query pack of ten queries", and the website's
# Queries page caption gives both figures.

my $query_file_count = scalar @query_ids;
my ($tool_total)    = $fixture_report =~ /from (\d+) query\/queries/;
my ($tool_security) = $fixture_report =~ /\d+ of (\d+) security queries reported findings/;

is_deeply([ $tool_total // -1, $tool_security // -1 ],
    [ $query_file_count, $finding_query_count ],
    'database analyze counts agree with the query pack')
    or diag("the pack has $query_file_count query files, $finding_query_count of them findings");

my ($readme_pack) = $readme =~ /security query pack of (\w+) queries/;
is(word_count($readme_pack) // -1, $finding_query_count,
    'README security query count matches the pack');

my ($caption_files, $caption_findings);
if ($queries_page =~ /<caption>Pack <code>codeql4perl\/perl-security<\/code>,\s*(\w+)\s+query\s+files,\s*(\w+)\s+of\s+them\s+security\s+findings/) {
    ($caption_files, $caption_findings) = ($1, $2);
}
is_deeply([ word_count($caption_files) // -1, word_count($caption_findings) // -1 ],
    [ $query_file_count, $finding_query_count ],
    'website Queries page caption counts match the pack')
    or diag('the caption should read: eleven query files, ten of them security findings');

done_testing();
