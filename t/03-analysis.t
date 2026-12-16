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

# A credential is a secret value, not a resource locator or a file path, and a
# literal in a test file under t/ is a fixture rather than a secret.
my $loc_tmp = File::Temp->newdir(CLEANUP => 1);
my $loc_db = CodeQL4Perl::Database->create("$loc_tmp", overwrite => 1);
my $loc_ex = CodeQL4Perl::Extractor->new(db => $loc_db);
$loc_db->begin;
$loc_ex->extract_source('locators.pl', <<'END');
my $secret     = 'path:/private/secret-file.csv';
my $api_key    = 'table:users';
my $password   = 'https://example.com/vault';
my $token      = '/etc/credentials/token';
my $credential = 'hunter2';
END
$loc_ex->extract_source('t/credentials.t', <<'END');
my $password = 'hunter2';
my $api_key  = 'AKIAIOSFODNN7EXAMPLE';
END
$loc_ex->extract_source('nested/t/fixtures.pl', <<'END');
my $secret = 'letmein';
END
$loc_db->commit;
is_deeply(locations($loc_db, 'ql/perl/security/HardcodedCredentials.ql'),
    ['locators.pl:5'],
    'a locator is not a secret, and a literal in a test file under t/ is not reported');
$loc_db->finish;

# %ENV stays untrusted when it is handed on as a hash reference: _env
# returns \%ENV, and a key read from that reference is still user input.
my $env_tmp = File::Temp->newdir(CLEANUP => 1);
my $env_db = CodeQL4Perl::Database->create("$env_tmp", overwrite => 1);
my $env_ex = CodeQL4Perl::Extractor->new(db => $env_db);
$env_db->begin;
$env_ex->extract_source('envref.pl', <<'END');
package EnvRef;
sub _env {
    my $self = shift;
    return $self->{'_env'} || \%ENV;
}
sub open_agent {
    my $self = shift;
    my $ua = $self->_env->{'HTTP_USER_AGENT'};
    open(my $fh, '<', $ua) or die $!;
}
sub agent_re {
    my $self = shift;
    my $ua = $self->_env->{'HTTP_USER_AGENT'};
    return qr/^$ua/;
}
END
$env_db->commit;
CodeQL4Perl::Taint->new(db => $env_db)->run;
is_deeply([ sort @{ locations($env_db, 'ql/perl/security/PathTraversal.ql') } ],
    ['envref.pl:9'],
    'a key of a %ENV hash reference reaches open()');
is_deeply([ sort @{ locations($env_db, 'ql/perl/security/RegexInjection.ql') } ],
    ['envref.pl:14'],
    'a key of a %ENV hash reference reaches qr//');
$env_db->finish;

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

# $1, $2 and higher are copies of the variable the match ran on, including a
# hash or array element.  A pattern anchored at both ends captures nothing
# untrusted, so the copies are clean; an unanchored pattern can capture part of
# an untrusted value, so the taint follows the capture to the sink.
my $cap_tmp = File::Temp->newdir(CLEANUP => 1);

my $cap_tainted_db
    = CodeQL4Perl::Database->create("$cap_tmp/tainted", overwrite => 1);
my $cap_tainted_ex = CodeQL4Perl::Extractor->new(db => $cap_tainted_db);
$cap_tainted_db->begin;
$cap_tainted_ex->extract_source('capture-unanchored.pl', <<'END');
my $raw = $ENV{QUERY};
$raw =~ /(\w+)/;
my $rc = $1;
system($rc);
END
$cap_tainted_db->commit;
CodeQL4Perl::Taint->new(db => $cap_tainted_db)->run;
is_deeply(locations($cap_tainted_db, 'ql/perl/security/CommandInjection.ql'),
    ['capture-unanchored.pl:4'],
    'a value captured by an unanchored match stays tainted');
$cap_tainted_db->finish;

my $cap_clean_db
    = CodeQL4Perl::Database->create("$cap_tmp/clean", overwrite => 1);
my $cap_clean_ex = CodeQL4Perl::Extractor->new(db => $cap_clean_db);
$cap_clean_db->begin;
$cap_clean_ex->extract_source('capture-anchored.pl', <<'END');
my $code = $ENV{COUNTRY};
if ($code =~ /^(\w+)-(\w+)$/) {
    my $cc = $1;
    system($cc);
    system($2);
}
END
$cap_clean_db->commit;
CodeQL4Perl::Taint->new(db => $cap_clean_db)->run;
is_deeply(locations($cap_clean_db, 'ql/perl/security/CommandInjection.ql'),
    [], 'a value captured by an anchored match stops being tainted');
$cap_clean_db->finish;

# `my ($path) = $raw =~ /\A(...)\z/` is the same clean anchored capture in
# list assignment form, even when the guard's message interpolates the input.
my $cap_list_db
    = CodeQL4Perl::Database->create("$cap_tmp/list", overwrite => 1);
my $cap_list_ex = CodeQL4Perl::Extractor->new(db => $cap_list_db);
$cap_list_db->begin;
$cap_list_ex->extract_source('capture-list.pl', <<'END');
sub read_file {
    my ($safe_path) = $ENV{QUERY} =~ /\A([^\x00\r\n]+)\z/
        or die "Invalid path '$ENV{QUERY}'\n";
    open(my $fh, '<:raw', $safe_path) or die "Cannot open $safe_path: $!\n";
}
END
$cap_list_db->commit;
CodeQL4Perl::Taint->new(db => $cap_list_db)->run;
is_deeply(locations($cap_list_db, 'ql/perl/security/PathTraversal.ql'),
    [], 'a list-assigned capture from an anchored match is clean');
$cap_list_db->finish;

# The same list assignment with an unanchored pattern stays tainted.
my $cap_list_bad_db
    = CodeQL4Perl::Database->create("$cap_tmp/list-bad", overwrite => 1);
my $cap_list_bad_ex = CodeQL4Perl::Extractor->new(db => $cap_list_bad_db);
$cap_list_bad_db->begin;
$cap_list_bad_ex->extract_source('capture-list-bad.pl', <<'END');
my ($unsafe) = $ENV{QUERY} =~ /([^\x00\r\n]+)/;
open(my $fh, '<', $unsafe) or die;
END
$cap_list_bad_db->commit;
CodeQL4Perl::Taint->new(db => $cap_list_bad_db)->run;
is_deeply(locations($cap_list_bad_db, 'ql/perl/security/PathTraversal.ql'),
    ['capture-list-bad.pl:2'],
    'a list-assigned capture from an unanchored match stays tainted');
$cap_list_bad_db->finish;

# A constant anchored pattern in a variable gets the same clean result.
my $cap_const_db
    = CodeQL4Perl::Database->create("$cap_tmp/list-const", overwrite => 1);
my $cap_const_ex = CodeQL4Perl::Extractor->new(db => $cap_const_db);
$cap_const_db->begin;
$cap_const_ex->extract_source('capture-list-const.pl', <<'END');
my $SAFE = qr/\A([^\x00\r\n]+)\z/;
my ($safe) = $ENV{QUERY} =~ $SAFE;
open(my $fh, '<', $safe) or die;
END
$cap_const_db->commit;
CodeQL4Perl::Taint->new(db => $cap_const_db)->run;
is_deeply(locations($cap_const_db, 'ql/perl/security/PathTraversal.ql'),
    [], 'a list-assigned capture from an anchored constant pattern is clean');
$cap_const_db->finish;

# Dropping the matched variable's ref does not hide another tainted value in
# the same expression.
my $cap_mix_db
    = CodeQL4Perl::Database->create("$cap_tmp/list-mix", overwrite => 1);
my $cap_mix_ex = CodeQL4Perl::Extractor->new(db => $cap_mix_db);
$cap_mix_db->begin;
$cap_mix_ex->extract_source('capture-list-mix.pl', <<'END');
my $mixed = ($ENV{QUERY} =~ /\A\w+\z/) . $ENV{OTHER};
system($mixed);
END
$cap_mix_db->commit;
CodeQL4Perl::Taint->new(db => $cap_mix_db)->run;
is_deeply(locations($cap_mix_db, 'ql/perl/security/CommandInjection.ql'),
    ['capture-list-mix.pl:2'],
    'an anchored match does not clean other tainted values in the expression');
$cap_mix_db->finish;

# Every capture group copies what the match ran on, not only the first.
my $cap2_db
    = CodeQL4Perl::Database->create("$cap_tmp/second", overwrite => 1);
my $cap2_ex = CodeQL4Perl::Extractor->new(db => $cap2_db);
$cap2_db->begin;
$cap2_ex->extract_source('capture-second.pl', <<'END');
my $raw = $ENV{QUERY};
$raw =~ /(\w+)=(\w+)/;
my $value = $2;
system($value);
END
$cap2_db->commit;
CodeQL4Perl::Taint->new(db => $cap2_db)->run;
is_deeply(locations($cap2_db, 'ql/perl/security/CommandInjection.ql'),
    ['capture-second.pl:4'],
    'a value captured by $2 of an unanchored match stays tainted');
$cap2_db->finish;

# The match target can be a hash or array element: the capture copies that slot.
my $cap_hash_db
    = CodeQL4Perl::Database->create("$cap_tmp/hash", overwrite => 1);
my $cap_hash_ex = CodeQL4Perl::Extractor->new(db => $cap_hash_db);
$cap_hash_db->begin;
$cap_hash_ex->extract_source('capture-hash.pl', <<'END');
my %slot;
$slot{cmd} = $ENV{QUERY};
$slot{cmd} =~ /(\w+)/;
system($1);
END
$cap_hash_db->commit;
CodeQL4Perl::Taint->new(db => $cap_hash_db)->run;
is_deeply(locations($cap_hash_db, 'ql/perl/security/CommandInjection.ql'),
    ['capture-hash.pl:4'],
    'a capture from a hash element keeps the slot\'s taint');
$cap_hash_db->finish;

my $cap_array_db
    = CodeQL4Perl::Database->create("$cap_tmp/array", overwrite => 1);
my $cap_array_ex = CodeQL4Perl::Extractor->new(db => $cap_array_db);
$cap_array_db->begin;
$cap_array_ex->extract_source('capture-array.pl', <<'END');
my @slot;
$slot[0] = $ENV{QUERY};
$slot[0] =~ /(\w+)/;
system($1);
END
$cap_array_db->commit;
CodeQL4Perl::Taint->new(db => $cap_array_db)->run;
is_deeply(locations($cap_array_db, 'ql/perl/security/CommandInjection.ql'),
    ['capture-array.pl:4'],
    'a capture from an array element keeps the slot\'s taint');
$cap_array_db->finish;

# The pattern can be a constant held in a variable, as in
# `Readonly my $RE => qr/(\w+)/;` followed by `$x =~ $RE`.
my $cap_var_db
    = CodeQL4Perl::Database->create("$cap_tmp/varpattern", overwrite => 1);
my $cap_var_ex = CodeQL4Perl::Extractor->new(db => $cap_var_db);
$cap_var_db->begin;
$cap_var_ex->extract_source('capture-varpattern.pl', <<'END');
Readonly my $PATTERN => qr/(\w+)/;
my $raw = $ENV{QUERY};
$raw =~ $PATTERN;
system($1);
END
$cap_var_db->commit;
CodeQL4Perl::Taint->new(db => $cap_var_db)->run;
is_deeply(locations($cap_var_db, 'ql/perl/security/CommandInjection.ql'),
    ['capture-varpattern.pl:4'],
    'a capture from a constant pattern in a variable stays tainted');
$cap_var_db->finish;

# Two subs can each name their pattern $RE.  A match uses the pattern of its
# own scope: the unanchored one captures taint, the anchored one does not.
my $cap_scope_db
    = CodeQL4Perl::Database->create("$cap_tmp/varpattern-scope", overwrite => 1);
my $cap_scope_ex = CodeQL4Perl::Extractor->new(db => $cap_scope_db);
$cap_scope_db->begin;
$cap_scope_ex->extract_source('capture-varbind.pl', <<'END');
sub capture {
    my $RE = qr/(\w+)/;
    my $raw = $ENV{QUERY};
    $raw =~ $RE;
    system($1);
}
sub validate {
    my $RE = qr/^[\w-]+\z/;
    my $raw = $ENV{USER};
    return 1 if $raw =~ $RE;
    return 0;
}
END
$cap_scope_db->commit;
CodeQL4Perl::Taint->new(db => $cap_scope_db)->run;
is_deeply(locations($cap_scope_db, 'ql/perl/security/CommandInjection.ql'),
    ['capture-varbind.pl:5'],
    'each sub matches on the pattern of its own scope');
$cap_scope_db->finish;

# A validating pattern held in a variable clears the value it matched.
my $san_var_db
    = CodeQL4Perl::Database->create("$cap_tmp/varpattern-validate", overwrite => 1);
my $san_var_ex = CodeQL4Perl::Extractor->new(db => $san_var_db);
$san_var_db->begin;
$san_var_ex->extract_source('validate-varpattern.pl', <<'END');
my $RE = qr/^\d+$/;
my $n = $ENV{COUNT};
if ($n =~ $RE) {
    system($n);
}
END
$san_var_db->commit;
CodeQL4Perl::Taint->new(db => $san_var_db)->run;
is_deeply(locations($san_var_db, 'ql/perl/security/CommandInjection.ql'), [],
    'a validating pattern in a variable clears the value it matched');
$san_var_db->finish;

# A `Readonly` pattern is a declaration in its own scope, like `my`: two subs
# can each name their pattern $RE, and each match uses its own pattern.
my $ro_dup_db
    = CodeQL4Perl::Database->create("$cap_tmp/readonly-dup", overwrite => 1);
my $ro_dup_ex = CodeQL4Perl::Extractor->new(db => $ro_dup_db);
$ro_dup_db->begin;
$ro_dup_ex->extract_source('capture-readonly-dup.pl', <<'END');
sub capture {
    Readonly my $RE => qr/(\w+)/;
    my $raw = $ENV{QUERY};
    $raw =~ $RE;
    system($1);
}
sub validate {
    Readonly my $RE => qr/^[\w-]+\z/;
    my $raw = $ENV{USER};
    return 1 if $raw =~ $RE;
    return 0;
}
END
$ro_dup_db->commit;
CodeQL4Perl::Taint->new(db => $ro_dup_db)->run;
is_deeply(locations($ro_dup_db, 'ql/perl/security/CommandInjection.ql'),
    ['capture-readonly-dup.pl:5'],
    'each sub follows its own Readonly pattern');
$ro_dup_db->finish;

# `Readonly::Scalar` is the common qualified spelling and declares the same
# per-scope pattern.
my $ro_scalar_db
    = CodeQL4Perl::Database->create("$cap_tmp/readonly-scalar", overwrite => 1);
my $ro_scalar_ex = CodeQL4Perl::Extractor->new(db => $ro_scalar_db);
$ro_scalar_db->begin;
$ro_scalar_ex->extract_source('capture-readonly-scalar.pl', <<'END');
sub capture {
    Readonly::Scalar my $RE => qr/(\w+)/;
    my $raw = $ENV{QUERY};
    $raw =~ $RE;
    system($1);
}
sub validate {
    Readonly::Scalar my $RE => qr/^[\w-]+\z/;
    my $raw = $ENV{USER};
    return 1 if $raw =~ $RE;
    return 0;
}
END
$ro_scalar_db->commit;
CodeQL4Perl::Taint->new(db => $ro_scalar_db)->run;
is_deeply(locations($ro_scalar_db, 'ql/perl/security/CommandInjection.ql'),
    ['capture-readonly-scalar.pl:5'],
    'each sub follows its own Readonly::Scalar pattern');
$ro_scalar_db->finish;

$db->finish;
$clean->finish;
done_testing();
