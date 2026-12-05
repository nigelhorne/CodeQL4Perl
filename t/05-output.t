use strict;
use warnings;
use Test::More;
use lib 'lib';

use JSON::PP;
use File::Temp ();
use CodeQL4Perl::Database;
use CodeQL4Perl::Extractor;
use CodeQL4Perl::Taint;
use CodeQL4Perl::Engine;
use CodeQL4Perl::QL;
use CodeQL4Perl::Output;
use CodeQL4Perl::CLI;

my $root = 't/fixtures';
my $tmp  = File::Temp->newdir(CLEANUP => 1);
my $db   = CodeQL4Perl::Database->create("$tmp", overwrite => 1, source_root => $root);
my $ex   = CodeQL4Perl::Extractor->new(db => $db);
$db->begin;
$ex->extract_tree($root, CodeQL4Perl::CLI->discover_files($root));
$db->commit;
CodeQL4Perl::Taint->new(db => $db)->run;

my $engine  = CodeQL4Perl::Engine->new(db => $db);
my $query   = CodeQL4Perl::QL->parse_file('ql/perl/security/CommandInjection.ql');
my $result  = $engine->run_query($query);
my $results = [$result];

ok(scalar @{ $result->{rows} } > 0, 'query has results to format');

# --- text --------------------------------------------------------------
my $text = CodeQL4Perl::Output->format('text', $results);
like($text, qr{^vulnerable/app\.pl:13:1: error: }m, 'text output is file:line:col: severity: message');
like($text, qr/\[perl\/command-injection\]/, 'text output ends with the query id');
like($text, qr/Found \d+ result/, 'text output has a summary');
like($text, qr/^perl\/command-injection \(error\) - Shell command injection \(\d+ findings?\)$/m,
    'text output names the query and its finding count');
like($text, qr/^  Untrusted input reaches a shell command, letting an attacker run arbitrary commands\.$/m,
    'text output says what the query looks for');
like($text, qr/^error is a definite security defect, warning/m,
    'the summary explains what error and warning mean');
like($text, qr/\d+ of \d+ security queries reported findings/, 'the summary counts clean queries');

# A query that ran and found nothing must not read like a failure.
my $empty = { %$result, rows => [], fingerprints => undef };
my $empty_text = CodeQL4Perl::Output->format('text', [$empty]);
like($empty_text, qr/^perl\/command-injection \(error\) - Shell command injection \(no findings\)$/m,
    'a clean query says it found nothing');
unlike($empty_text, qr/^vulnerable\//m, 'a clean query has no result lines');
unlike($empty_text, qr/Severity is the confidence/, 'a clean run has no severity legend');
unlike($empty_text, qr/security queries reported findings/, 'a clean run has no query count note');

# --- csv ---------------------------------------------------------------
my $csv = CodeQL4Perl::Output->format('csv', $results);
like($csv, qr/^c,f\.source,f\.sink,message$/m, 'csv header uses the column labels');
like($csv, qr/^vulnerable\/app\.pl:13:1,/m, 'csv location cells are file:line:col');

# --- json --------------------------------------------------------------
my $json_text = CodeQL4Perl::Output->format('json', $results);
my $json = JSON::PP->new->decode($json_text);
is($json->{tool}{name}, 'CodeQL4Perl', 'json names the tool');
is($json->{queries}[0]{id}, 'perl/command-injection', 'json carries the query id');
is_deeply($json->{queries}[0]{columns}, ['c', 'f.source', 'f.sink', 'message'], 'json columns are labelled');
my $first = $json->{queries}[0]{results}[0];
is(ref $first->[0], 'HASH', 'node cells are objects with locations');
is($first->[0]{file}, 'vulnerable/app.pl', 'json location has the file');
ok(defined $first->[0]{line}, 'json location has the line');
ok($json->{queries}[0]{paths}, 'json carries the dataflow path');
is($json->{queries}[0]{paths}[0][0]{step}, 'source', 'the json path starts at the source');
is($json->{queries}[0]{paths}[0][-1]{step}, 'sink', 'the json path ends at the sink');

# --- sarif -------------------------------------------------------------
my $sarif_text = CodeQL4Perl::Output->format('sarif', $results);
my $sarif = JSON::PP->new->decode($sarif_text);
is($sarif->{version}, '2.1.0', 'sarif version');
is(scalar @{ $sarif->{runs} }, 1, 'a single run holds every query');
my $run = $sarif->{runs}[0];
is($run->{tool}{driver}{name}, 'CodeQL4Perl', 'sarif driver name');
is($run->{tool}{driver}{rules}[0]{id}, 'perl/command-injection', 'sarif rule id');
is($run->{tool}{driver}{rules}[0]{defaultConfiguration}{level}, 'error', 'sarif rule level');
like($run->{tool}{driver}{rules}[0]{properties}{'security-severity'}, qr/^\d/, 'sarif security-severity');
ok((grep { $_ eq 'security' } @{ $run->{tool}{driver}{rules}[0]{properties}{tags} }), 'sarif tags');

my $sres = $run->{results}[0];
is($sres->{ruleId}, 'perl/command-injection', 'sarif result rule id');
is($sres->{level}, 'error', 'sarif result level');
my $region = $sres->{locations}[0]{physicalLocation}{region};
ok(defined $region->{startLine}, 'sarif region has a start line');
ok(defined $region->{startColumn}, 'sarif region has a start column');
cmp_ok($region->{endLine}, '>=', $region->{startLine}, 'sarif end line is after the start');
like($sres->{locations}[0]{physicalLocation}{artifactLocation}{uri}, qr/vulnerable/,
    'sarif artifact uri is the source path');
ok($sres->{partialFingerprints}{'codeql4perl/v1'}, 'sarif result has a fingerprint');
ok($sres->{partialFingerprints}{'primaryLocationLineHash'},
    'sarif result has the fingerprint name code scanning tracks');
is($sres->{ruleIndex}, 0, 'sarif result points at its rule');

# Code scanning rejects a file whose runs share a tool and category, so all
# queries share one run and each result points at its own rule.
my $spare = {
    %$result,
    meta         => { %{ $result->{meta} }, id => 'perl/spare-query' },
    rows         => [],
    fingerprints => undef,
};
my $merged = JSON::PP->new->decode(
    CodeQL4Perl::Output->format('sarif', [$result, $spare]));
is(scalar @{ $merged->{runs} }, 1, 'two queries still produce one run');
is_deeply([ map { $_->{id} } @{ $merged->{runs}[0]{tool}{driver}{rules} } ],
    ['perl/command-injection', 'perl/spare-query'], 'every query is a rule in that run');
is($merged->{runs}[0]{results}[0]{ruleIndex}, 0, 'the first query keeps ruleIndex 0');

# --- sarif code flows --------------------------------------------------
ok($sres->{codeFlows}, 'a path-problem result carries codeFlows');
my $thread = $sres->{codeFlows}[0]{threadFlows}[0]{locations};
ok(@$thread >= 3, 'the thread flow has the intermediate steps');
is($thread->[0]{executionOrder}, 1, 'the first step has executionOrder 1');
is($thread->[0]{importance}, 'essential', 'the source step is essential');
like($thread->[0]{location}{message}{text}, qr/CGI|parameter|environment|input/,
    'the first step describes where the input enters');
is($thread->[0]{location}{physicalLocation}{region}{startLine}, 10,
    'the first step is at the source line');
my $last = $thread->[-1];
is($last->{importance}, 'essential', 'the sink step is essential');
like($last->{location}{message}{text}, qr/sink|system/, 'the last step describes the sink');
is($last->{location}{physicalLocation}{artifactLocation}{uri}, 'vulnerable/app.pl',
    'the last step is in the vulnerable file');
is($last->{location}{physicalLocation}{region}{startLine}, 13,
    'the last step is at the reported line');
is($last->{executionOrder}, scalar @$thread, 'execution orders are contiguous');
like($thread->[1]{location}{message}{text}, qr/assigned to|interpolated/,
    'intermediate steps explain the flow');
ok((grep { ($_->{location}{message}{text} // '') =~ /interpolated/ } @$thread),
    'the flow records the interpolation');

# A plain problem query has no code flow.
my $plain = $engine->run_query(
    CodeQL4Perl::QL->parse_file('ql/perl/security/HardcodedCredentials.ql'));
my $plain_sarif = JSON::PP->new->decode(
    CodeQL4Perl::Output->format('sarif', [$plain]));
ok(!$plain_sarif->{runs}[0]{results}[0]{codeFlows},
    'a problem-kind result has no code flow');

# --- multiple queries --------------------------------------------------
my $metric = $engine->run_query(
    CodeQL4Perl::QL->parse_file('ql/perl/security/Metrics.ql'));
my $multi = CodeQL4Perl::Output->format('sarif', [$result, $metric]);
my $multi_sarif = JSON::PP->new->decode($multi);
is(scalar @{ $multi_sarif->{runs} }, 1, 'metric queries are not emitted as sarif runs');

my $metric_text = CodeQL4Perl::Output->format('text', [$metric]);
like($metric_text, qr/^  m\.name  m\.value$/m, 'metric output prints a table');
like($metric_text, qr/^  Not a finding: counts of the facts/m,
    'metric output says it reports counts rather than findings');

$db->finish;
done_testing();
