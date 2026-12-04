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

# A qualified name is the same package variable as the plain name in that
# package: taint flows from `our $cmd` under `package Foo` to `$Foo::cmd`.
my $root = 't/fixtures-qualified';
my $tmp  = File::Temp->newdir(CLEANUP => 1);
my $db   = CodeQL4Perl::Database->create("$tmp", overwrite => 1, source_root => $root);
my $ex   = CodeQL4Perl::Extractor->new(db => $db);
$db->begin;
$ex->extract_tree($root, CodeQL4Perl::CLI->discover_files($root));
$db->commit;
CodeQL4Perl::Taint->new(db => $db)->run;

my $qualified = $db->select_all(
    q{SELECT name, package FROM variables WHERE name LIKE '%::%'});
is_deeply($qualified, [], 'no variable is stored under its qualified name');

my $cmds = $db->select_all(
    q{SELECT package FROM variables WHERE name = '$cmd' ORDER BY package});
is_deeply([ map { $_->{package} } @$cmds ], [ 'Bar', 'Foo', 'main' ],
    '$Foo::cmd is the $cmd variable of package Foo, not a file-level global');

my $engine = CodeQL4Perl::Engine->new(db => $db);

sub lines {
    my ($query_file) = @_;
    my $result = $engine->run_query(CodeQL4Perl::QL->parse_file($query_file));
    return [ sort { $a <=> $b } map {
        my $loc = CodeQL4Perl::Output::location_for($_);
        $loc ? $loc->{line} : 0
    } @{ $result->{rows} } ];
}

is_deeply(lines('ql/perl/security/CommandInjection.ql'), [ 11, 15 ],
    'taint reaches both the plain and the qualified read of $Foo::cmd');
is_deeply(lines('ql/perl/security/PathTraversal.ql'), [],
    'never-assigned qualified names stay clean');

done_testing();
