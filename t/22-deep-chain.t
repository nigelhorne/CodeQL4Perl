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

# The value crosses eight subroutine boundaries before system() uses it.  The
# depth limit counts those hops, so the whole chain is followed and the sink is
# reported; counting every evaluation would stop about halfway.
my $root = 't/fixtures-deep-chain';
my $tmp  = File::Temp->newdir(CLEANUP => 1);
my $db   = CodeQL4Perl::Database->create("$tmp", overwrite => 1, source_root => $root);
my $ex   = CodeQL4Perl::Extractor->new(db => $db);
$db->begin;
$ex->extract_tree($root, CodeQL4Perl::CLI->discover_files($root));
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

is_deeply(lines('ql/perl/security/CommandInjection.ql'), [43],
    'a sink eight call hops from the source is still reported');

my $flows = $db->select_all(q{
    SELECT id, source_file, sink_file, nsteps FROM TaintFlow
    WHERE kind = 'CommandInjection'});
is(scalar @$flows, 1, 'the chain produces one flow');
is_deeply([ map { "$_->{source_file} -> $_->{sink_file}" } @$flows ],
    ['app.pl -> lib/Chain.pm'], 'the flow runs from main into the chain module');

my $params = $db->select_all(q{
    SELECT COUNT(*) AS n FROM TaintPathStep
    WHERE kind = 'parameter' AND flow = ?}, $flows->[0]{id});
is($params->[0]{n}, 8, 'every hand-off in the chain is on the recorded path');

done_testing();
