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

# Two things must not create taint: a method receiver flowing into the method's
# result, and a method call resolving to the one sub that shares its name.
# `Widget->describe($cmd)` and the direct system($cmd) are the controls: both
# still resolve and reach their sinks, so the suppressions are not simply the
# analysis failing to run.
my $root = 't/fixtures-method-noise';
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

is_deeply(lines('ql/perl/security/CommandInjection.ql'), [17, 26],
    'the class method call and the direct sink are reported, not the accessor '
    . 'result or the same-named sub');
is_deeply(lines('ql/perl/security/PathTraversal.ql'), [],
    'the unrelated sink kind stays empty');

my $flows = $db->select_all(q{
    SELECT source_file, sink_file FROM TaintFlow WHERE kind = 'CommandInjection'});
is(scalar @$flows, 2, 'the tainted object produces no flow of its own');
is_deeply([ sort map { "$_->{source_file} -> $_->{sink_file}" } @$flows ],
    ['app.pl -> app.pl', 'app.pl -> lib/Widget.pm'],
    'the flows are the class method and the direct one, not through Flusher.pm');

done_testing();
