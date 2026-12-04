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

# Parameter classes are taken from the call sites in source order: file path,
# then line and column.  A parameter that receives two classes follows the one
# from the earliest call site in the source, which is not always the one with
# the lowest call id.  Here the files are extracted backwards (ZZ.pm first, so
# its call site gets the lower id) while AA.pm sorts first by path, so ordering
# by id instead of by source position would pick the wrong class.
my $root = 't/fixtures-callsite-order';
my $tmp  = File::Temp->newdir(CLEANUP => 1);
my $db   = CodeQL4Perl::Database->create("$tmp", overwrite => 1, source_root => $root);
my $ex   = CodeQL4Perl::Extractor->new(db => $db);
my @files = sort { $b cmp $a } CodeQL4Perl::CLI->discover_files($root);
$db->begin;
$ex->extract_tree($root, @files);
$db->commit;
CodeQL4Perl::Taint->new(db => $db)->run;

my $engine = CodeQL4Perl::Engine->new(db => $db);

sub lines {
    my ($query_file) = @_;
    my $result = $engine->run_query(CodeQL4Perl::QL->parse_file($query_file));
    return [ sort { $a <=> $b } map {
        my $loc = CodeQL4Perl::Output::location_for($_);
        $loc ? $loc->{line} : 0
    } @{ $result->{rows} } ];
}

# The premise: the two call sites of the helper have ids in the opposite order
# to their file paths, so this test cannot pass by sorting on ids.
my $sites = $db->select_all(q{
    SELECT c.id, c.line, f.path FROM calls c JOIN files f ON f.id = c.file
    WHERE c.name = 'dispatch' ORDER BY c.id});
is(scalar @$sites, 2, 'the helper has two call sites');
is_deeply([ map { $_->{path} } @$sites ], ['lib/ZZ.pm', 'lib/AA.pm'],
    'the call ids run opposite to the source order of the call sites');

is_deeply(lines('ql/perl/security/PathTraversal.ql'), [11],
    'the class from the earlier call site in source order is followed');
is_deeply(lines('ql/perl/security/CommandInjection.ql'), [],
    'the class from the later call site is not followed');

my $flows = $db->select_all(q{
    SELECT sink_file FROM TaintFlow WHERE kind = 'PathTraversal'});
is(scalar @$flows, 1, 'the chosen class produces one flow');
is_deeply([ map { $_->{sink_file} } @$flows ], ['lib/Cache.pm'],
    'the flow ends in the class named by the earlier call site');

done_testing();
