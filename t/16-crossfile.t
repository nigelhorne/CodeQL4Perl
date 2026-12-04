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

# A call to a name imported with `use Module qw(name)` resolves to that
# module's sub even when another module defines the same name, so taint flows
# from the calling file into the helper's sink.
my $root = 't/fixtures-crossfile';
my $tmp  = File::Temp->newdir(CLEANUP => 1);
my $db   = CodeQL4Perl::Database->create("$tmp", overwrite => 1, source_root => $root);
my $ex   = CodeQL4Perl::Extractor->new(db => $db);
$db->begin;
$ex->extract_tree($root, CodeQL4Perl::CLI->discover_files($root));
$db->commit;
CodeQL4Perl::Taint->new(db => $db)->run;

my $imports = $db->select_all(
    q{SELECT module, name FROM Import WHERE name = 'run'});
is_deeply([ map { "$_->{module}::$_->{name}" } @$imports ], ['Left::run'],
    'use Left qw(run) records the imported name');

my $engine = CodeQL4Perl::Engine->new(db => $db);

sub lines {
    my ($query_file) = @_;
    my $result = $engine->run_query(CodeQL4Perl::QL->parse_file($query_file));
    return [ sort { $a <=> $b } map {
        my $loc = CodeQL4Perl::Output::location_for($_);
        $loc ? $loc->{line} : 0
    } @{ $result->{rows} } ];
}

is_deeply(lines('ql/perl/security/CommandInjection.ql'), [ 7, 12 ],
    'both the imported call and the package-qualified call reach Left.pm sinks');
is_deeply(lines('ql/perl/security/PathTraversal.ql'), [],
    'the module with a same-named helper that ignores its argument stays clean');

my $flows = $db->select_all(q{
    SELECT source_file, sink_file FROM TaintFlow
    WHERE kind = 'CommandInjection'});
is(scalar @$flows, 2, 'two cross-file flows are recorded');
is_deeply([ map { "$_->{source_file} -> $_->{sink_file}" } sort { $a->{sink_file} cmp $b->{sink_file} } @$flows ],
    [ 'app.pl -> lib/Left.pm', 'app.pl -> lib/Left.pm' ],
    'each flow starts in the script and ends in the module');

done_testing();
