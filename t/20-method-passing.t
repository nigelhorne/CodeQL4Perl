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

# An object built in one file keeps its class when it is passed to a helper or
# method in another file, so `$obj->save` there reaches the right class's sink
# even though two classes define `save`.
my $root = 't/fixtures-crossfile-pass';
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
    'both passed objects reach the sink in their own class');
is_deeply(lines('ql/perl/security/PathTraversal.ql'), [],
    'the unrelated sink kind stays empty');

my $flows = $db->select_all(q{
    SELECT source_file, sink_file FROM TaintFlow
    WHERE kind = 'CommandInjection'});
is(scalar @$flows, 2, 'each passed object produces a cross-file flow');
is_deeply([ map { "$_->{source_file} -> $_->{sink_file}" }
        sort { $a->{sink_file} cmp $b->{sink_file} } @$flows ],
    [ 'app.pl -> lib/Cache.pm', 'app.pl -> lib/Widget.pm' ],
    'each flow ends in the module of the object built in app.pl');

done_testing();
