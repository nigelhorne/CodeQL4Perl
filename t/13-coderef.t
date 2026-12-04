use strict;
use warnings;
use Test::More;
use lib 'lib';

use File::Temp ();
use CodeQL4Perl::Database;
use CodeQL4Perl::Extractor;
use CodeQL4Perl::CLI;

# A `&name` symbol is a subroutine reference. It belongs in the AST, but it is
# not a variable and must not appear in the Variable relation.
my $root = 't/fixtures-coderef';
my $tmp  = File::Temp->newdir(CLEANUP => 1);
my $db   = CodeQL4Perl::Database->create("$tmp", overwrite => 1, source_root => $root);
my $ex   = CodeQL4Perl::Extractor->new(db => $db);
$db->begin;
$ex->extract_tree($root, CodeQL4Perl::CLI->discover_files($root));
$db->commit;

my $vars = $db->select_all(q{SELECT name FROM variables WHERE name LIKE '&%'});
is_deeply($vars, [], '&helper and &main::helper are not Variable rows');

my $accesses = $db->select_all(q{
    SELECT COUNT(*) AS n FROM var_accesses va
    JOIN variables v ON v.id = va.var WHERE v.name LIKE '&%'});
is($accesses->[0]{n}, 0, 'coderefs have no variable accesses');

my $nodes = $db->select_all(q{
    SELECT name FROM nodes WHERE kind = 'Variable' AND name LIKE '&%' ORDER BY id});
is_deeply([ map { $_->{name} } @$nodes ], [ '&helper', '&main::helper', '&helper' ],
    'the coderef symbols still have AST nodes');

my $scalars = $db->select_all(q{
    SELECT name FROM variables WHERE name IN ('$code', '$qualified') ORDER BY name});
is_deeply([ map { $_->{name} } @$scalars ], [ '$code', '$qualified' ],
    'scalars holding coderefs are still variables');

done_testing();
