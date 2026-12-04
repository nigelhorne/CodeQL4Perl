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

# Two packages in one file have separate package variables, while a file-scope
# lexical stays visible across a `package` line.
my $root = 't/fixtures-packages';
my $tmp  = File::Temp->newdir(CLEANUP => 1);
my $db   = CodeQL4Perl::Database->create("$tmp", overwrite => 1, source_root => $root);
my $ex   = CodeQL4Perl::Extractor->new(db => $db);
$db->begin;
$ex->extract_tree($root, CodeQL4Perl::CLI->discover_files($root));
$db->commit;
CodeQL4Perl::Taint->new(db => $db)->run;

my $cmds = $db->select_all(
    q{SELECT package FROM variables WHERE name = '$cmd' ORDER BY package});
is(scalar(@$cmds), 2, '$cmd in package Foo and package Bar are two variables');
is_deeply([ map { $_->{package} } @$cmds ], [ 'Bar', 'Foo' ],
    'the two $cmd variables belong to their own packages');

my $engine = CodeQL4Perl::Engine->new(db => $db);

sub lines {
    my ($query_file) = @_;
    my $result = $engine->run_query(CodeQL4Perl::QL->parse_file($query_file));
    return [ sort { $a <=> $b } map {
        my $loc = CodeQL4Perl::Output::location_for($_);
        $loc ? $loc->{line} : 0
    } @{ $result->{rows} } ];
}

# Foo's tainted $cmd is reported; Bar's unnamed $cmd and literal $cmd are not.
# The file-scope lexical is visible from the Bar sub, because `my` ignores
# package declarations.
is_deeply(lines('ql/perl/security/CommandInjection.ql'), [ 13, 30 ],
    'taint stays in $Foo::cmd and the lexical reaches the Bar sub');
is_deeply(lines('ql/perl/security/PathTraversal.ql'), [],
    'no findings from the unrelated package variables');

done_testing();
