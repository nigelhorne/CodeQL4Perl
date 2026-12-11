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

# The website's index page shows the same sample output, with some of the
# counter lines and a fixed demo path.  Compare every line it shows with the
# real run; the demo path is compared by shape only.

my $index_page = slurp('website/html/index.html');
my ($index_sample) = $index_page
    =~ /<code>database create<\/code> says what it extracted.*?<pre><code>(.*?)<\/code><\/pre>/s;
ok(defined $index_sample, 'the website index page shows database create output');

my @index_drift;
for my $line (split /\n/, $index_sample // '') {
    next if $line eq '';
    if ($line =~ /^Created CodeQL4Perl database at /) {
        push @index_drift, $line unless $create_path_line;
        next;
    }
    push @index_drift, $line unless $create_lines{$line} || $report_lines{$line};
}
is_deeply(\@index_drift, [], 'website index sample matches the scan')
    or diag("The scan of t/fixtures printed:\n$fixture_created");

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

# The query-language page copies the same relations table.  Check its rows
# against print-schema as well, with id and entity left out as above.

my $ql_page = slurp('website/html/ql.html');
my ($ql_table) = $ql_page =~ /<h2>Relations<\/h2>.*?(<table>.*?<\/table>)/s;
ok($ql_table, 'the website query-language page has a relations table');

my (%ql_columns, @ql_relations);
while (($ql_table // '') =~ /<td><code>(\w+)<\/code><\/td>\s*<td>(.*?)<\/td>/gs) {
    my ($relation, $cell) = ($1, $2);
    push @ql_relations, $relation;
    $ql_columns{$relation} = [ $cell =~ /<code>(\w+)<\/code>/g ];
}

is_deeply([ sort @ql_relations ], [ sort keys %schema_columns ],
    'website query-language relations table lists every relation print-schema shows')
    or diag('print-schema shows: ' . join(', ', sort keys %schema_columns));

is_deeply(\%ql_columns, \%schema_columns,
    'website query-language relations table columns match print-schema')
    or diag("print-schema reported:\n$schema_text");

# The page also shows the output of t/queries/ShellCalls.ql.  Run that query
# against the fixture database and compare every line the page shows; "..."
# stands for elided results.

my ($ql_output) = $ql_page
    =~ /\$ bin\/codeql4perl query run t\/queries\/ShellCalls\.ql[^\n]*\n(.*?)<\/code><\/pre>/s;
ok(defined $ql_output, 'the website query-language page shows query output');

my ($shell_calls) = cli('query', 'run', 't/queries/ShellCalls.ql',
    '--database', $fixture_db);
my %shell_lines = map { $_ => 1 } split /\n/, $shell_calls;
my @ql_drift;
for my $line (split /\n/, $ql_output // '') {
    next if $line eq '' || $line =~ /^\s*\.\.\.\s*$/;
    push @ql_drift, $line unless $shell_lines{$line};
}
is_deeply(\@ql_drift, [],
    'website query-language sample query output matches the run')
    or diag("The query run printed:\n$shell_calls");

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

my ($index_queries)
    = $index_page =~ /&mdash; the (\w+) security queries, what each reports/;
is(word_count($index_queries) // -1, $finding_query_count,
    'website index page security query count matches the pack');

# --- the dataflow page --------------------------------------------------
# Its sanitiser table writes out the extractor's %SANITIZER, and its limits
# section gives the taint pass's sweep and hop counts.

require CodeQL4Perl::Database;
require CodeQL4Perl::Extractor;
require CodeQL4Perl::Taint;

my $dataflow_page = slurp('website/html/dataflow.html');

my ($sanitizer_table)
    = $dataflow_page =~ /<h2>Sanitisers<\/h2>.*?(<table>.*?<\/table>)/s;
ok($sanitizer_table, 'the website dataflow page has a sanitiser table');

my %KIND_WORD = (
    command => 'CommandInjection',
    code    => 'CodeInjection',
    format  => 'FormatString',
    path    => 'PathTraversal',
    regex   => 'RegexInjection',
    sql     => 'SqlInjection',
);

my %page_sanitizers;
while (($sanitizer_table // '')
    =~ /<td>((?:<code>[^<]+<\/code>[^<]*)+)<\/td>\s*<td>(.*?)<\/td>/gs) {
    my ($names, $clears) = ($1, $2);
    my @kinds;
    if ($clears =~ /\bevery kind\b/) {
        @kinds = ('*');
    } else {
        @kinds = map { $KIND_WORD{ lc $_ } }
            grep { exists $KIND_WORD{ lc $_ } } $clears =~ /([A-Za-z]+)/g;
    }
    for my $name ($names =~ /<code>([^<]+)<\/code>/g) {
        next if $name =~ /^\$/;    # the ($dbh-&gt;quote) example beside quote
        $page_sanitizers{$name} = join ' ', sort @kinds;
    }
}

my %sanitizer_kinds = map {
    $_ => join ' ', sort @{ $CodeQL4Perl::Extractor::SANITIZER{$_} }
} keys %CodeQL4Perl::Extractor::SANITIZER;
is_deeply(\%page_sanitizers, \%sanitizer_kinds,
    'website dataflow sanitiser table matches the extractor')
    or diag('the extractor has: ' . join(', ', sort keys %sanitizer_kinds));

# The sink-kind table names every kind in @SINKS, plus the three kinds the
# query pack reports from facts other than a sink call.  Each row's
# Operations column names the functions behind its kind; each name must be a
# sink of that kind in @SINKS, except two-argument open, which
# _sinks_for_call registers in code.  The column groups names ("the other
# file operations"), so it cannot be required to list them all.

my ($sink_table) = $dataflow_page =~ /<h2>Sinks<\/h2>.*?(<table>.*?<\/table>)/s;
ok($sink_table, 'the website dataflow page has a sink-kind table');

my %SINK_WORD = (
    'command injection'      => 'CommandInjection',
    'code injection'         => 'CodeInjection',
    'sql injection'          => 'SqlInjection',
    'path traversal'         => 'PathTraversal',
    'format string'          => 'FormatString',
    'regex injection'        => 'RegexInjection',
    'unsafe deserialization' => 'UnsafeDeserialization',
    'insecure randomness'    => 'InsecureRandomness',
    'hard-coded credentials' => 'HardCodedCredentials',
    'world-writable file'    => 'WorldWritableFile',
);

my %sink_names;
for my $spec (@CodeQL4Perl::Extractor::SINKS) {
    $sink_names{ $spec->[1]{kind} }{ $spec->[0] } = 1;
}
my %sink_extra = (
    CommandInjection => { open => 1 },
    PathTraversal    => { open => 1 },
);

my (@page_sink_kinds, @name_drift);
for my $row (($sink_table // '') =~ /<tr>(.*?)<\/tr>/gs) {
    my @cell = $row =~ /<td>(.*?)<\/td>/gs;
    next unless @cell >= 3;
    (my $label = $cell[0]) =~ s/<[^>]+>//g;
    $label =~ s/&[^;]+;//g;
    $label =~ s/^\s+|\s+$//g;
    my $kind = $SINK_WORD{ lc $label };
    push @page_sink_kinds, $kind;
    next unless $kind && $sink_names{$kind};

    for my $code ($cell[1] =~ /<code>(.*?)<\/code>/g) {
        (my $name = $code) =~ s{//$}{};
        $name =~ s/.*:://;
        next if $name !~ /^\w+$/;
        push @name_drift, "$label: $name is not a $kind sink"
            unless $sink_names{$kind}{$name} || $sink_extra{$kind}{$name};
    }
}

is(scalar(grep { !defined } @page_sink_kinds), 0,
    'every sink-kind row names a kind the test knows');
my @query_only = qw(InsecureRandomness HardCodedCredentials WorldWritableFile);
is_deeply([ sort grep { defined } @page_sink_kinds ],
    [ sort(keys %sink_names, @query_only) ],
    'website dataflow sink-kind table lists every kind in @SINKS')
    or diag('@SINKS has kinds: ' . join(', ', sort keys %sink_names));
is_deeply(\@name_drift, [],
    'website dataflow operations column names @SINKS sinks for the kind')
    or diag(join("\n", @name_drift));

# The step-kind table names the kinds the taint pass writes to taint_steps.
# One snippet records every one of them: a source, the assignment that
# carries it, two returns and the calls that receive them, an argument, a
# parameter, an interpolation and the sink.

my ($step_table)
    = $dataflow_page =~ /<h2>Dataflow paths<\/h2>.*?(<table>.*?<\/table>)/s;
ok($step_table, 'the website dataflow page has a step-kind table');

my @page_steps = ($step_table // '')
    =~ /<td><code>([a-z]+)<\/code><\/td>/g;

my ($readme_step_table)
    = $readme =~ /(\| Step kind \| Meaning \|\n(?:\|[^\n]*\n)+)/;
ok($readme_step_table, 'the README has a step-kind table');
my @readme_step_kinds
    = ($readme_step_table // '') =~ /^\| `(\w+)` \|/mg;

my $step_db = CodeQL4Perl::Database->create("$tmp/steps", overwrite => 1);
my $step_extractor = CodeQL4Perl::Extractor->new(db => $step_db);
$step_db->begin;
$step_extractor->extract_source('steps.pl', <<'END');
use CGI;
my $q = CGI->new;
sub fetch { my $v = $q->param('x'); return $v; }
sub fmt   { my $a = shift; return "ls $a"; }
system(fmt(fetch()));
END
$step_db->commit;
CodeQL4Perl::Taint->new(db => $step_db)->run;
my $step_rows = $step_db->select_all(
    'SELECT DISTINCT kind FROM taint_steps');
my @recorded_steps = sort map { $_->{kind} } @$step_rows;
for my $table (
    [ 'README', \@readme_step_kinds ],
    [ 'website', \@page_steps ],
) {
    my ($name, $kinds) = @$table;
    is_deeply([ sort @$kinds ], \@recorded_steps,
        "$name step-kind table matches the steps the analysis records")
        or diag('the analysis recorded: ' . join(', ', @recorded_steps));
}

# Both pages show the path the taint pass records for
# vulnerable/pipeline.pl:20. Compare every line with that flow's steps, in
# order; "..." stands for elided steps, so every real step must be shown or
# elided and a changed step or location fails.

my $path_db = CodeQL4Perl::Database->create("$tmp/path", overwrite => 1);
my $path_extractor = CodeQL4Perl::Extractor->new(db => $path_db);
$path_db->begin;
for my $name (qw(app.pl pipeline.pl)) {
    open my $fh, '<', "t/fixtures/vulnerable/$name"
        or die "cannot read t/fixtures/vulnerable/$name: $!\n";
    local $/;
    $path_extractor->extract_source("vulnerable/$name", scalar <$fh>);
    close $fh;
}
$path_db->commit;
CodeQL4Perl::Taint->new(db => $path_db)->run;

my ($path_flow) = @{ $path_db->select_all(
    'SELECT id FROM TaintFlow WHERE sink_file = ? AND sink_line = 20',
    'vulnerable/pipeline.pl') };
ok($path_flow, 'the fixtures record a flow to vulnerable/pipeline.pl:20');

my $path_steps = $path_db->select_all(
    'SELECT s.kind, s.description, f.path, n.line
       FROM taint_steps s
       LEFT JOIN nodes n ON n.id = s.node
       LEFT JOIN files f ON f.id = n.file
      WHERE s.flow = ? ORDER BY s.position', $path_flow ? $path_flow->{id} : -1);
my @recorded_path = map {
    "$_->{path}:$_->{line} $_->{description} ($_->{kind})"
} @$path_steps;

sub documented_path {
    my ($block) = @_;
    my @lines;
    for my $line (split /\n/, $block // '') {
        next if $line eq '';
        if ($line =~ /^\s*\.\.\.\s*$/) {
            push @lines, '...';
        } elsif ($line =~ /^(\S+:\d+)\s+(.*?)\s+\((\w+)\)$/) {
            push @lines, "$1 $2 ($3)";
        } else {
            push @lines, "unreadable: $line";
        }
    }
    return \@lines;
}

sub path_matches {
    my ($doc, $real, $di, $ri) = @_;
    return $ri == @$real if $di == @$doc;
    if ($doc->[$di] eq '...') {
        return 1 if path_matches($doc, $real, $di + 1, $ri);
        return 0 if $ri == @$real;
        return path_matches($doc, $real, $di, $ri + 1);
    }
    return 0 if $ri == @$real || $doc->[$di] ne $real->[$ri];
    return path_matches($doc, $real, $di + 1, $ri + 1);
}

my ($readme_path) = $readme
    =~ /recorded path is:\s*\n\s*```\n(.*?)```/s;
ok(defined $readme_path, 'the README shows the pipeline.pl:20 path');

my ($page_path) = $dataflow_page
    =~ /recorded path is:\s*<\/p>\s*<pre><code>(.*?)<\/code><\/pre>/s;
ok(defined $page_path, 'the website dataflow page shows the pipeline.pl:20 path');

for my $page (
    [ 'README', $readme_path ],
    [ 'website', $page_path ],
) {
    my ($name, $block) = @$page;
    ok(path_matches(documented_path($block), \@recorded_path, 0, 0),
        "$name recorded path matches the taint pass")
        or diag("The taint pass recorded:\n"
            . join('', map { "  $_\n" } @recorded_path));
}

my ($sweeps) = $dataflow_page =~ /\((\w+) sweeps\)/;
is(word_count($sweeps) // -1, $CodeQL4Perl::Taint::MAX_SWEEPS,
    'website dataflow sweep count matches the analysis');

my ($hops) = $dataflow_page =~ /(\w+) call hops/;
is(word_count($hops) // -1, $CodeQL4Perl::Taint::MAX_HOPS,
    'website dataflow call-hop figure matches the analysis');

# --- the CI page's exit-code table --------------------------------------
# Check that the statuses the page lists are the ones the tool returns for
# success, an error and an unknown command.

my $ci_page = slurp('website/html/ci.html');
my ($exit_table) = $ci_page =~ /<h2>Exit codes<\/h2>.*?(<table>.*?<\/table>)/s;
ok($exit_table, 'the website CI page has an exit-code table');

my @page_statuses = ($exit_table // '') =~ /<td><code>(\d+)<\/code><\/td>/g;
my $error_status   = (cli('database', 'analyze', "$tmp/no-such-db"))[1];
my $unknown_status = (cli('no-such-command'))[1];
is_deeply([ sort { $a <=> $b } @page_statuses ],
    [ sort { $a <=> $b } ($create_status, $error_status, $unknown_status) ],
    'website CI exit-code table lists the statuses the tool returns')
    or diag("the tool returned $create_status for success, $error_status"
        . " for an error and $unknown_status for an unknown command");

done_testing();
