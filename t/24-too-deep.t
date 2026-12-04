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

# A value that crosses twelve call hops is one hop past the limit, so the sink
# is not reported.  Raising the limit on the same database finds it, which shows
# the chain itself is extracted and the limit is what stops the flow.
my $root = 't/fixtures-too-deep';
my $tmp  = File::Temp->newdir(CLEANUP => 1);
my $db   = CodeQL4Perl::Database->create("$tmp", overwrite => 1, source_root => $root);
my $ex   = CodeQL4Perl::Extractor->new(db => $db);
$db->begin;
$ex->extract_tree($root, CodeQL4Perl::CLI->discover_files($root));
$db->commit;

my $engine = CodeQL4Perl::Engine->new(db => $db);

sub lines {
    my ($query_file) = @_;
    my $result = $engine->run_query(CodeQL4Perl::QL->parse_file($query_file));
    return [ sort { $a <=> $b } map {
        my $loc = CodeQL4Perl::Output::location_for($_);
        $loc ? $loc->{line} : 0
    } @{ $result->{rows} } ];
}

CodeQL4Perl::Taint->new(db => $db)->run;
is_deeply(lines('ql/perl/security/CommandInjection.ql'), [],
    'a chain one hop longer than the limit is not reported');
my $flows = $db->select_all(q{SELECT COUNT(*) AS n FROM TaintFlow});
is($flows->[0]{n}, 0, 'no flow is recorded for the too-deep chain');

{
    local $CodeQL4Perl::Taint::MAX_HOPS = 12;
    CodeQL4Perl::Taint->new(db => $db)->run;
}
is_deeply(lines('ql/perl/security/CommandInjection.ql'), [63],
    'the same chain is found once the limit allows its twelve hops');

done_testing();
