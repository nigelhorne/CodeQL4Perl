use strict;
use warnings;
use Test::More;
use lib 'lib';

use File::Temp ();
use CodeQL4Perl::Database;
use CodeQL4Perl::Extractor;
use CodeQL4Perl::CLI;

my $root = 't/fixtures';
my $tmp  = File::Temp->newdir(CLEANUP => 1);
my $db   = CodeQL4Perl::Database->create("$tmp", overwrite => 1, source_root => $root);

my @files = CodeQL4Perl::CLI->discover_files($root);
is(scalar @files, 3, 'discovered three Perl files');

my $extractor = CodeQL4Perl::Extractor->new(db => $db);
$db->begin;
$extractor->extract_tree($root, @files);
$db->commit;

is(scalar @{ $extractor->log_messages }, 0, 'every file parsed without error');

my $stats = $db->stats;
is($stats->{files}, 3, 'three files in the database');
cmp_ok($stats->{lines}, '>', 100, 'line count recorded');
cmp_ok($stats->{nodes}, '>', 300, 'AST nodes extracted');
is($stats->{subs}, 3, 'three subroutines');

# --- calls -------------------------------------------------------------
my $system = $db->select_all(
    "SELECT c.line, f.path FROM calls c JOIN files f ON f.id = c.file
     WHERE c.name = 'system' ORDER BY f.path, c.line");
ok(scalar @$system >= 4, 'system() calls recorded');
my @system_sites = map { "$_->{path}:$_->{line}" } @$system;
ok((grep { $_ eq 'vulnerable/app.pl:13' } @system_sites),
    'calls are attributed to their file and line');

my $method = $db->select_row(
    "SELECT c.is_method, c.invocant FROM calls c
     WHERE c.name = 'param' AND c.is_method = 1 LIMIT 1");
ok($method, 'method calls are distinguished from plain calls');
ok($method->{invocant}, 'method call records its invocant node');

# --- subroutines and their parameters ----------------------------------
my $run = $db->select_row("SELECT * FROM subs WHERE name = 'run_command'");
ok($run, 'run_command sub recorded');
is($run->{nparams}, 1, 'one parameter');
is($run->{is_method}, 0, 'not a method');

my $handle = $db->select_row("SELECT * FROM subs WHERE name = 'handle_request'");
is($handle->{nparams}, 2, 'shift-form parameters are recognised');

my $params = $db->select_all(
    'SELECT name, position FROM params WHERE sub = ? ORDER BY position',
    $handle->{id});
is_deeply([ map { $_->{name} } @$params ], ['$input', '$cgi'],
    'parameters are in declaration order');

# --- declarations, assignments and interpolation -----------------------
my $name_decl = $db->select_row(
    "SELECT v.name, d.decl_kind FROM var_decls d JOIN variables v ON v.id = d.var
     WHERE v.name = '\$name' AND d.decl_kind = 'my' LIMIT 1");
is($name_decl->{decl_kind}, 'my', 'lexical declaration recorded');

my $sql = $db->select_row(
    "SELECT a.*, n.kind AS value_kind, n.value AS value_text
     FROM assignments a
     JOIN variables v ON v.id = a.var
     LEFT JOIN nodes n ON n.id = a.value
     WHERE v.name = '\$sql'");
is($sql->{value_kind}, 'StringLiteral', 'assignment remembers its value node');
like($sql->{value_text}, qr/SELECT/, 'the value is the SQL string');

my $interp = $db->select_all(
    "SELECT i.line, i.handle, v.name
     FROM interpolations i JOIN variables v ON v.id = i.var
     ORDER BY i.line");
ok(scalar @$interp >= 8, 'interpolations recorded');
ok((grep { $_->{name} eq '$dir' } @$interp), 'interpolated $dir found');
my $env_access = $db->select_row(
    "SELECT a.handle FROM var_accesses a JOIN variables v ON v.id = a.var
     WHERE v.name = '\$ENV' AND a.handle = '{PATH}' LIMIT 1");
is($env_access->{handle}, '{PATH}', 'subscript handle recorded on the variable access');

my $quoted = $db->select_row(
    "SELECT a.sanitized FROM assignments a JOIN variables v ON v.id = a.var
     WHERE v.name = '\$quoted'");
is($quoted->{sanitized}, 1, 'quotemeta() marks an assignment as sanitised');

# --- compound assignments ----------------------------------------------
# A plain `=` replaces the variable, so it does not reference its own name;
# only a compound assignment (`$x .= ...`, `$x += ...`) reads the old value.
my $self_refs = $db->select_all(
    "SELECT COUNT(*) AS n FROM expr_refs r
     JOIN assignments a ON a.id = r.owner_id
     WHERE r.owner_kind = 'assignment' AND r.var = a.var AND r.node = a.lhs_node");
is($self_refs->[0]{n}, 0,
    'a plain assignment does not reference its own variable');

my $tmp2 = File::Temp->newdir(CLEANUP => 1);
open my $afh, '>', "$tmp2/append.pl" or die "$tmp2/append.pl: $!";
print {$afh} "my \$sql = 'SELECT';\n\$sql .= ' 1';\n";
close $afh or die 'close: $!';
my $db2 = CodeQL4Perl::Database->create("$tmp2/db", overwrite => 1,
    source_root => "$tmp2");
my $ex2 = CodeQL4Perl::Extractor->new(db => $db2);
$db2->begin;
$ex2->extract_tree("$tmp2", CodeQL4Perl::CLI->discover_files("$tmp2"));
$db2->commit;
my $append = $db2->select_row(
    "SELECT a.id FROM assignments a WHERE a.op = '.=' LIMIT 1");
ok($append, '.= assignment recorded');
my $own = $db2->select_all(
    'SELECT COUNT(*) AS n FROM expr_refs r
     WHERE r.owner_kind = ? AND r.owner_id = ? AND r.node = ?',
    'assignment', $append->{id},
    $db2->select_row('SELECT lhs_node FROM assignments WHERE id = ?',
        $append->{id})->{lhs_node});
is($own->[0]{n}, 1, 'a compound assignment still reads its own variable');
$db2->finish;

# --- sources and sinks -------------------------------------------------
my $sources = $db->select_all('SELECT kind, description FROM taint_sources');
ok((grep { $_->{kind} eq 'call' } @$sources), 'call sources recorded');
ok((grep { $_->{kind} eq 'environment' } @$sources), 'environment sources recorded');

my $sink_kinds = $db->select_all(
    'SELECT DISTINCT kind FROM taint_sinks ORDER BY kind');
my @kinds = map { $_->{kind} } @$sink_kinds;
is_deeply(\@kinds, [qw(CodeInjection CommandInjection FormatString PathTraversal
    RegexInjection SqlInjection UnsafeDeserialization)],
    'all sink kinds are represented in the vulnerable fixture');

my $open_sinks = $db->select_all(
    "SELECT s.kind, s.arg_index FROM taint_sinks s JOIN calls c ON c.id = s.call
     WHERE c.name = 'open' AND c.nargs = 2");
ok((grep { $_->{kind} eq 'CommandInjection' && $_->{arg_index} == 1 } @$open_sinks),
    'two-argument open() is a command injection sink on its mode argument');

my $three_arg = $db->select_all(
    "SELECT s.kind, s.arg_index FROM taint_sinks s JOIN calls c ON c.id = s.call
     WHERE c.name = 'open' AND c.nargs = 3");
ok((grep { $_->{kind} eq 'PathTraversal' && $_->{arg_index} == 2 } @$three_arg),
    'three-argument open() is a path traversal sink on its path argument');
ok(!(grep { $_->{kind} eq 'CommandInjection' } @$three_arg),
    'three-argument open() is not a command injection sink');

# --- other facts -------------------------------------------------------
my $inc = $db->select_all("SELECT module FROM includes WHERE type = 'use'");
ok((grep { $_->{module} eq 'CGI' } @$inc), 'use CGI recorded as an include');

my $regexes = $db->select_all("SELECT value FROM literals WHERE kind = 'regex'");
ok(scalar @$regexes >= 1, 'regex literals recorded');

$db->finish;
done_testing();
