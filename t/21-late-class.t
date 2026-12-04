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

# Resolution starts before the object's class is known: the call in AHelper.pm
# first matches AHelper::save by package name.  Once the caller's argument
# supplies the class, the call must move to Widget::save.  A parameter that
# receives two classes must pick by call-site source order, not hash order.
my $root = 't/fixtures-crossfile-late';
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

is_deeply(lines('ql/perl/security/CommandInjection.ql'), [12],
    'the class method replaces the caller package sub once the class is known');
is_deeply(lines('ql/perl/security/PathTraversal.ql'), [7],
    'a parameter with two classes uses the first call site in source order');

my $flows = $db->select_all(q{
    SELECT kind, source_file, sink_file FROM TaintFlow
    WHERE kind IN ('CommandInjection', 'PathTraversal')});
is(scalar @$flows, 2, 'each dispatch produces exactly one flow');
is_deeply([ map { "$_->{kind}: $_->{source_file} -> $_->{sink_file}" }
        sort { $a->{kind} cmp $b->{kind} } @$flows ],
    [ 'CommandInjection: lib/Client.pm -> lib/Widget.pm',
      'PathTraversal: lib/Client.pm -> lib/Cache.pm' ],
    'flows end in the dispatched class, not the fallback sub');

my $fallback = $db->select_all(q{
    SELECT COUNT(*) AS n FROM TaintFlow WHERE sink_file = 'lib/AHelper.pm'});
is($fallback->[0]{n}, 0, 'the same-named package sub is not the target');

done_testing();
