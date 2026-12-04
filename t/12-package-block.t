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

# `package Inner { ... }` owns the variables in its body and ends at the
# closing brace, so the surrounding package is current again afterwards.
my $root = 't/fixtures-package-block';
my $tmp  = File::Temp->newdir(CLEANUP => 1);
my $db   = CodeQL4Perl::Database->create("$tmp", overwrite => 1, source_root => $root);
my $ex   = CodeQL4Perl::Extractor->new(db => $db);
$db->begin;
$ex->extract_tree($root, CodeQL4Perl::CLI->discover_files($root));
$db->commit;
CodeQL4Perl::Taint->new(db => $db)->run;

my $cmds = $db->select_all(
    q{SELECT package FROM variables WHERE name = '$cmd' ORDER BY package});
is_deeply([ map { $_->{package} } @$cmds ], [ 'Inner', 'Outer' ],
    'the block body declares $Inner::cmd next to $Outer::cmd');

my $reads = $db->select_all(q{
    SELECT v.package, va.line
    FROM var_accesses va JOIN variables v ON v.id = va.var
    WHERE v.name = '$cmd' AND va.mode = 'read' AND va.line IN (12, 19, 24, 28)});
my %by_line = map { $_->{line} => $_->{package} } @$reads;
is($by_line{12}, 'Outer', 'the read before the block is $Outer::cmd');
is($by_line{19}, 'Inner', 'the body of the package block is extracted');
is($by_line{24}, 'Outer', 'the enclosing package is restored after the block');
is($by_line{28}, 'Inner', 'the qualified read still names the block variable');

my $engine = CodeQL4Perl::Engine->new(db => $db);

sub lines {
    my ($query_file) = @_;
    my $result = $engine->run_query(CodeQL4Perl::QL->parse_file($query_file));
    return [ sort { $a <=> $b } map {
        my $loc = CodeQL4Perl::Output::location_for($_);
        $loc ? $loc->{line} : 0
    } @{ $result->{rows} } ];
}

is_deeply(lines('ql/perl/security/CommandInjection.ql'), [ 19, 28 ],
    'only the inner $cmd is tainted, inside the block and when read qualified');
is_deeply(lines('ql/perl/security/PathTraversal.ql'), [],
    'no findings from the outer package variables');

done_testing();
