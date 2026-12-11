use strict;
use warnings;
use Test::More;
use lib 'lib';

use File::Temp ();
use CodeQL4Perl::Database;
use CodeQL4Perl::Extractor;
use CodeQL4Perl::Taint;
use CodeQL4Perl::Engine;
use CodeQL4Perl::QL;
use CodeQL4Perl::Output;
use CodeQL4Perl::CLI;

sub build {
    my ($root, $with_taint) = @_;
    my $tmp = File::Temp->newdir(CLEANUP => 1);
    my $db = CodeQL4Perl::Database->create("$tmp", overwrite => 1, source_root => $root);
    my $ex = CodeQL4Perl::Extractor->new(db => $db);
    $db->begin;
    $ex->extract_tree($root, CodeQL4Perl::CLI->discover_files($root));
    $db->commit;
    CodeQL4Perl::Taint->new(db => $db)->run if $with_taint;
    return ($db, $tmp);
}

sub locations {
    my ($db, $query_file) = @_;
    my $engine = CodeQL4Perl::Engine->new(db => $db);
    my $result = $engine->run_query(CodeQL4Perl::QL->parse_file($query_file));
    return [
        map {
            my $loc = CodeQL4Perl::Output::location_for($_);
            $loc ? "$loc->{file}:$loc->{line}" : 'no-location'
        } @{ $result->{rows} }
    ];
}

my ($db, $tmp) = build('t/fixtures', 1);
my $flows = $db->get_metric('taintFlows');
cmp_ok($flows, '>', 10, "taint analysis produced flows ($flows)");

# What the vulnerable fixture must report.
my %expected = (
    'perl/command-injection' => [
        qw(vulnerable/app.pl:13 vulnerable/app.pl:14 vulnerable/app.pl:15
           vulnerable/app.pl:41 vulnerable/pipeline.pl:20 vulnerable/pipeline.pl:27),
    ],
    'perl/code-injection' => ['vulnerable/app.pl:18'],
    'perl/sql-injection'  => ['vulnerable/app.pl:23'],
    'perl/format-string'  => ['vulnerable/app.pl:30'],
    'perl/regex-injection' => ['vulnerable/app.pl:33'],
    'perl/unsafe-deserialization' => ['vulnerable/app.pl:37'],
    'perl/path-traversal' => [
        qw(vulnerable/app.pl:15 vulnerable/app.pl:26 vulnerable/app.pl:27
           vulnerable/pipeline.pl:35),
    ],
    'perl/hardcoded-credentials' => [
        qw(vulnerable/pipeline.pl:6 vulnerable/pipeline.pl:7),
    ],
    'perl/insecure-randomness' => [
        qw(vulnerable/pipeline.pl:11 vulnerable/pipeline.pl:12),
    ],
    'perl/world-writable-file' => ['vulnerable/pipeline.pl:15'],
);

my %query_file = (
    'perl/command-injection'      => 'CommandInjection.ql',
    'perl/code-injection'         => 'CodeInjection.ql',
    'perl/sql-injection'          => 'SqlInjection.ql',
    'perl/format-string'          => 'FormatString.ql',
    'perl/regex-injection'        => 'RegexInjection.ql',
    'perl/unsafe-deserialization' => 'UnsafeDeserialization.ql',
    'perl/path-traversal'         => 'PathTraversal.ql',
    'perl/hardcoded-credentials'  => 'HardcodedCredentials.ql',
    'perl/insecure-randomness'    => 'InsecureRandomness.ql',
    'perl/world-writable-file'    => 'WorldWritableFile.ql',
);

for my $id (sort keys %expected) {
    my @got = sort @{ locations($db, "ql/perl/security/$query_file{$id}") };
    is_deeply(\@got, [ sort @{ $expected{$id} } ], "$id reports exactly the vulnerable sites");
}

# Explicit anti-false-positives.
my @cmd = @{ locations($db, 'ql/perl/security/CommandInjection.ql') };
ok(!(grep { /app\.pl:50/ } @cmd), 'quotemeta() prevents a command injection finding');
ok(!(grep { /app\.pl:47/ } @cmd), 'a multi-argument system() call is not shell injection');
ok(!(grep { /app\.pl:44/ } @cmd), 'a literal command is not reported');

my @cmd_full = @{ locations($db, 'ql/perl/security/CommandInjection.ql') };
ok(!(grep { /pipeline\.pl:28/ } @cmd_full), 'a literal three-argument open is not reported');

# The clean fixture must produce nothing at all.
my ($clean, $clean_tmp) = build('t/fixtures/clean', 1);
is($clean->get_metric('taintFlows'), 0, 'no taint flows in the clean fixture');
for my $id (sort keys %query_file) {
    my @got = @{ locations($clean, "ql/perl/security/$query_file{$id}") };
    is(scalar @got, 0, "$id is silent on the clean fixture");
}

# Sanitised values do not flow: no recorded path travels through $quoted.
my @vias = map { $_->{via} } @{ $db->select_all('SELECT DISTINCT via FROM taint_flows') };
ok(!(grep { defined && $_ eq '\$quoted' } @vias), 'no flow carries the sanitised $quoted');

# Every flow records an ordered path with the endpoints it claims.
my $flow_rows = $db->select_all(
    'SELECT id, source_node, sink_node FROM taint_flows ORDER BY id');
ok(scalar @$flow_rows > 0, 'there are flows to inspect');

my (@path_problems, %step_kinds);
for my $f (@$flow_rows) {
    my $steps = $db->select_all(
        'SELECT position, node, kind FROM taint_steps WHERE flow = ? ORDER BY position',
        $f->{id});
    if (!@$steps) {
        push @path_problems, "flow $f->{id} has no steps";
        next;
    }
    push @path_problems, "flow $f->{id} does not start at its source"
        unless defined $steps->[0]{node} && $steps->[0]{node} == $f->{source_node};
    push @path_problems, "flow $f->{id} does not end at its sink"
        unless defined $steps->[-1]{node} && $steps->[-1]{node} == $f->{sink_node};
    push @path_problems, "flow $f->{id} does not start with a source step"
        unless $steps->[0]{kind} eq 'source';
    push @path_problems, "flow $f->{id} does not end with a sink step"
        unless $steps->[-1]{kind} eq 'sink';
    for my $i (0 .. $#$steps) {
        push @path_problems, "flow $f->{id} step $i is out of order"
            if $steps->[$i]{position} != $i;
        $step_kinds{ $steps->[$i]{kind} }++;
    }
}
is_deeply(\@path_problems, [], 'every taint flow records a complete, ordered path');

ok($step_kinds{assignment}, 'paths record the assignment that carries the value');
ok($step_kinds{interpolation}, 'paths record the string interpolation');
ok($step_kinds{parameter}, 'interprocedural paths record the parameter binding');
ok($step_kinds{argument}, 'paths record the call argument');

# A flow that leaves a subroutine through return records a return step at the
# return statement, between the assignment that carries the value and the
# call that takes it back out.
my $ret_tmp = File::Temp->newdir(CLEANUP => 1);
my $ret_db = CodeQL4Perl::Database->create("$ret_tmp", overwrite => 1);
my $ret_ex = CodeQL4Perl::Extractor->new(db => $ret_db);
$ret_db->begin;
$ret_ex->extract_source('return.pl', <<'END');
use CGI;
my $q = CGI->new;
sub fetch { my $v = $q->param('x'); return $v; }
system(fetch());
END
$ret_db->commit;
CodeQL4Perl::Taint->new(db => $ret_db)->run;

my ($ret_flow) = @{ $ret_db->select_all('SELECT id FROM taint_flows') };
ok($ret_flow, 'a flow through a subroutine return is recorded');

my $ret_steps = $ret_db->select_all(
    'SELECT position, node, kind, description FROM taint_steps WHERE flow = ? ORDER BY position',
    $ret_flow ? $ret_flow->{id} : -1);
my ($ret_step) = grep { $_->{kind} eq 'return' } @$ret_steps;
my ($ret_stmt) = @{ $ret_db->select_all(
    'SELECT node FROM returns WHERE sub IS NOT NULL') };
is($ret_step && $ret_step->{node}, $ret_stmt && $ret_stmt->{node},
    'the return step is at the return statement');
is($ret_step && $ret_step->{description}, 'returned from fetch()',
    'the return step describes the return');
$ret_db->finish;

# The analysis records which variable carried the taint.
my $via = $db->select_all(
    "SELECT DISTINCT via FROM taint_flows ORDER BY via");
ok((grep { $_->{via} =~ /CGI/ } @$via), 'the taint source is described in the flow');

# `return $x if $cond` returns $x, not $cond: a function that returns a
# constant path behind a tainted guard reports nothing.
my $guard_tmp = File::Temp->newdir(CLEANUP => 1);
my $guard_db = CodeQL4Perl::Database->create("$guard_tmp", overwrite => 1);
my $guard_ex = CodeQL4Perl::Extractor->new(db => $guard_db);
$guard_db->begin;
$guard_ex->extract_source('guard.pl', <<'END');
use CGI;
my $q = CGI->new;
sub checked {
    my ($path) = @_;
    return undef unless $q->param('ok');
    return '/tmp/fixed.csv';
}
my $file = checked($q->param('name'));
stat $file;
END
$guard_db->commit;
CodeQL4Perl::Taint->new(db => $guard_db)->run;
is(scalar @{ $guard_db->select_all('SELECT id FROM taint_flows') }, 0,
    'an if/unless modifier does not taint the returned value');
$guard_db->finish;

# The guard is not the value, but its calls are still facts: a sink there is
# reported.
my $gcall_tmp = File::Temp->newdir(CLEANUP => 1);
my $gcall_db = CodeQL4Perl::Database->create("$gcall_tmp", overwrite => 1);
my $gcall_ex = CodeQL4Perl::Extractor->new(db => $gcall_db);
$gcall_db->begin;
$gcall_ex->extract_source('guardcall.pl', <<'END');
use CGI;
my $q = CGI->new;
sub f {
    my $v = $q->param('x');
    return $v if system($q->param('cmd'));
    return $v;
}
my $r = f();
END
$gcall_db->commit;
CodeQL4Perl::Taint->new(db => $gcall_db)->run;
is_deeply(locations($gcall_db, 'ql/perl/security/CommandInjection.ql'),
    ['guardcall.pl:5'], 'a sink in a return guard is still reported');
$gcall_db->finish;

# A shift inside an anonymous sub shifts @_, not @ARGV: it is not input.
my $anon_tmp = File::Temp->newdir(CLEANUP => 1);
my $anon_db = CodeQL4Perl::Database->create("$anon_tmp", overwrite => 1);
my $anon_ex = CodeQL4Perl::Extractor->new(db => $anon_db);
$anon_db->begin;
$anon_ex->extract_source('anon.pl', <<'END');
my $run = sub {
    my $command = shift;
    system($command);
};
$run->('ls');
END
$anon_db->commit;
CodeQL4Perl::Taint->new(db => $anon_db)->run;
is(scalar @{ $anon_db->select_all('SELECT id FROM taint_flows') }, 0,
    'a shift inside an anonymous sub is not command line input');
$anon_db->finish;

# A prototype does not change that.
my $proto_tmp = File::Temp->newdir(CLEANUP => 1);
my $proto_db = CodeQL4Perl::Database->create("$proto_tmp", overwrite => 1);
my $proto_ex = CodeQL4Perl::Extractor->new(db => $proto_db);
$proto_db->begin;
$proto_ex->extract_source('proto.pl', <<'END');
my $run = sub ($$) {
    my $command = shift;
    system($command);
};
$run->('ls', 'x');
END
$proto_db->commit;
CodeQL4Perl::Taint->new(db => $proto_db)->run;
is(scalar @{ $proto_db->select_all('SELECT id FROM taint_flows') }, 0,
    'a shift in a prototyped anonymous sub is not command line input');
$proto_db->finish;

# An attribute does not change that either.
my $attr_tmp = File::Temp->newdir(CLEANUP => 1);
my $attr_db = CodeQL4Perl::Database->create("$attr_tmp", overwrite => 1);
my $attr_ex = CodeQL4Perl::Extractor->new(db => $attr_db);
$attr_db->begin;
$attr_ex->extract_source('attr.pl', <<'END');
my $run = sub :lvalue {
    my $command = shift;
    system($command);
};
$run->('ls');
END
$attr_db->commit;
CodeQL4Perl::Taint->new(db => $attr_db)->run;
is(scalar @{ $attr_db->select_all('SELECT id FROM taint_flows') }, 0,
    'a shift in an attributed anonymous sub is not command line input');
$attr_db->finish;

# A credential is a scalar value: a list or hash of test labels beside a name
# that suggests a password is not one, while a scalar of the same name is.
my $cred_tmp = File::Temp->newdir(CLEANUP => 1);
my $cred_db = CodeQL4Perl::Database->create("$cred_tmp", overwrite => 1);
my $cred_ex = CodeQL4Perl::Extractor->new(db => $cred_db);
$cred_db->begin;
$cred_ex->extract_source('credentials.pl', <<'END');
my @password_classes = ([ 'right', 'secret', 1 ], [ 'undef', undef, 0 ]);
my %password_lookup = (password => 'hunter2');
my $password = 'hunter2';
END
$cred_db->commit;
is_deeply(locations($cred_db, 'ql/perl/security/HardcodedCredentials.ql'),
    ['credentials.pl:3'],
    'the credential query reports the scalar, not the list or the hash');
$cred_db->finish;

# A credential can sit in a hash slot: the container name says nothing, but
# the key does.
my $slot_tmp = File::Temp->newdir(CLEANUP => 1);
my $slot_db = CodeQL4Perl::Database->create("$slot_tmp", overwrite => 1);
my $slot_ex = CodeQL4Perl::Extractor->new(db => $slot_db);
$slot_db->begin;
$slot_ex->extract_source('slots.pl', <<'END');
my $config = {};
$config->{password} = 'hunter2';
$config->{api_key} = 'AKIAIOSFODNN7EXAMPLE';
$config->{username} = 'admin';
$config{'db_password'} = 'letmein';
END
$slot_db->commit;
is_deeply([ sort @{ locations($slot_db, 'ql/perl/security/HardcodedCredentials.ql') } ],
    [ sort qw(slots.pl:2 slots.pl:3 slots.pl:5) ],
    'the credential query reports a literal in a credential-named hash slot');
$slot_db->finish;

# At file scope it still reads @ARGV.
my $argv_tmp = File::Temp->newdir(CLEANUP => 1);
my $argv_db = CodeQL4Perl::Database->create("$argv_tmp", overwrite => 1);
my $argv_ex = CodeQL4Perl::Extractor->new(db => $argv_db);
$argv_db->begin;
$argv_ex->extract_source('argv.pl', "my \$command = shift;\nsystem(\$command);\n");
$argv_db->commit;
CodeQL4Perl::Taint->new(db => $argv_db)->run;
is(scalar @{ $argv_db->select_all('SELECT id FROM taint_flows') }, 1,
    'a file-scope shift is still command line input');
$argv_db->finish;

$db->finish;
$clean->finish;
done_testing();
