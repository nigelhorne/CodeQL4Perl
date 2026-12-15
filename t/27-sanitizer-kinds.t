use strict;
use warnings;
use Test::More;
use lib 'lib';

use File::Temp ();
use CodeQL4Perl::Database;
use CodeQL4Perl::Extractor;
use CodeQL4Perl::Taint;

# Flow kinds found for a snippet that takes $x from the command line.
sub kinds_for {
    my ($body) = @_;
    my $tmp = File::Temp->newdir(CLEANUP => 1);
    my $db  = CodeQL4Perl::Database->create("$tmp", overwrite => 1);
    my $ex  = CodeQL4Perl::Extractor->new(db => $db);
    $db->begin;
    $ex->extract_source('t.pl', "my \$x = \$ARGV[0];\n$body\n");
    $db->commit;
    CodeQL4Perl::Taint->new(db => $db)->run;
    my $rows = $db->select_all(
        'SELECT DISTINCT kind FROM taint_flows ORDER BY kind');
    return [ map { $_->{kind} } @$rows ];
}

# A sanitiser clears only the sink kinds it protects.
is_deeply(kinds_for('system(quotemeta($x));'), [],
    'quotemeta protects a shell command');
is_deeply(kinds_for('system(encode_entities($x));'), ['CommandInjection'],
    'an HTML escaper does not protect a shell command');
is_deeply(kinds_for('system(escapeHTML($x));'), ['CommandInjection'],
    'escapeHTML does not protect a shell command');
is_deeply(kinds_for('eval(int($x));'), [],
    'int protects every kind');
is_deeply(kinds_for('eval(quotemeta($x));'), ['CodeInjection'],
    'quotemeta does not protect eval');
is_deeply(kinds_for('eval(uri_escape($x));'), ['CodeInjection'],
    'uri_escape does not protect eval');
is_deeply(kinds_for('unlink(basename($x));'), [],
    'basename protects a path');
is_deeply(kinds_for('system(basename($x));'), ['CommandInjection'],
    'basename does not protect a shell command');
is_deeply(kinds_for('$dbh->do(uri_escape($x));'), [],
    'uri_escape protects a SQL statement');

# One value, two sinks: only the unprotected sink reports.
is_deeply(
    kinds_for('my $q = basename($x); unlink($q); system($q);'),
    ['CommandInjection'],
    'a sanitised variable is clear for one sink kind and tainted for another');

# The sanitiser table and its helpers.
is(CodeQL4Perl::Extractor::sanitizer_kinds('int'), '*', 'int covers all kinds');
is(CodeQL4Perl::Extractor::sanitizer_kinds('basename'), 'PathTraversal',
    'basename covers paths only');
ok(!defined CodeQL4Perl::Extractor::sanitizer_kinds('encode_entities'),
    'an HTML escaper is not a sanitiser for these sinks');
ok(CodeQL4Perl::Extractor::sanitizes_kind(1, undef, 'SqlInjection'),
    'a flag with no kind list protects every kind');
ok(!CodeQL4Perl::Extractor::sanitizes_kind(0, '*', 'SqlInjection'),
    'an unset flag protects nothing');

# The Assignment view exposes how much a sanitiser clears, so a query can tell
# a path-only sanitiser from one that clears every kind.
my $tmp = File::Temp->newdir(CLEANUP => 1);
my $db  = CodeQL4Perl::Database->create("$tmp", overwrite => 1);
my $ex  = CodeQL4Perl::Extractor->new(db => $db);
$db->begin;
$ex->extract_source('t.pl',
    "my \$x = \$ARGV[0];\nmy \$path = basename(\$x);\nmy \$every = int(\$x);\n"
    . "my \$quoted = \$dbh->quote(\$x);\nmy \$prefix = \$x;\n"
    . "my \$mixed = \$prefix . \$dbh->quote(\$x);\n");
$db->commit;
my $rows = $db->select_all(
    'SELECT name, sanitized, sanitizes FROM Assignment ORDER BY name');
my ($every) = grep { $_->{name} eq '$every' } @$rows;
my ($path)  = grep { $_->{name} eq '$path' }  @$rows;
is($every->{sanitizes}, '*',
    'the view shows a sanitiser that clears every kind');
is($path->{sanitizes}, 'PathTraversal',
    'the view shows a path-only sanitiser as such');
is($path->{sanitized}, 1, 'the view still exposes the sanitised flag');
my ($quoted) = grep { $_->{name} eq '$quoted' } @$rows;
is($quoted->{sanitized}, 1, 'a method sanitiser marks the assignment sanitised');
is($quoted->{sanitizes}, 'SqlInjection',
    'a method sanitiser records the kinds it clears');
my ($mixed) = grep { $_->{name} eq '$mixed' } @$rows;
is($mixed->{sanitized}, 0,
    'a sanitiser inside a larger expression does not clean the assignment');
is_deeply(
    kinds_for('my $p = $x; my $q = $p . $dbh->quote($x); $dbh->do($q);'),
    ['SqlInjection'],
    'a tainted prefix survives a method sanitiser later in the expression');

# A sanitiser inside map applies to every element, so the map's value is clean
# for the kinds that sanitiser clears.
is_deeply(
    kinds_for('my @args = ($x); my $c = join " ", map { quotemeta($_) } @args; system($c);'),
    [],
    'quotemeta inside map clears a shell command');
is_deeply(
    kinds_for('my @a = ($x); my @b = ($x); my $c = join " ", map { quotemeta($_) } @a, @b; system($c);'),
    [],
    'a map keeps its comma-separated list inside another call');
is_deeply(
    kinds_for('my @args = ($x); my $c = join " ", map { quotemeta($_) } @args; eval($c);'),
    ['CodeInjection'],
    'quotemeta inside map does not clear code injection');
is_deeply(
    kinds_for('my @args = ($x); my $c = join " ", map { $_ } @args; system($c);'),
    ['CommandInjection'],
    'a map without a sanitiser stays tainted');
is_deeply(
    kinds_for('my @args = ($x); my $c = join " ", map { quotemeta($_) . $x } @args; system($c);'),
    ['CommandInjection'],
    'a map block with extra tainted data stays tainted');
$db->finish;

done_testing;
