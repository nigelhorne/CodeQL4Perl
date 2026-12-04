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

# A method call on an object built with Class->new or bless must reach the
# method's sink in that class, even though the class lives in another file.
my $root = 't/fixtures-crossfile-method';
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

is_deeply(lines('ql/perl/security/CommandInjection.ql'), [7, 12],
    'new and bless objects reach the sinks in their classes');
is_deeply(lines('ql/perl/security/PathTraversal.ql'), [],
    'the unrelated sink kind stays empty');

my $flows = $db->select_all(q{
    SELECT source_file, sink_file FROM TaintFlow
    WHERE kind = 'CommandInjection'});
is(scalar @$flows, 2, 'both method calls produce a cross-file flow');
is_deeply([ map { "$_->{source_file} -> $_->{sink_file}" }
        sort { $a->{sink_file} cmp $b->{sink_file} } @$flows ],
    [ 'app.pl -> lib/Cache.pm', 'app.pl -> lib/Widget.pm' ],
    'each flow ends in the module of its object class');

done_testing();
