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

# Two packages in one file import a same-named helper from different modules.
# Resolution must follow the importing package, or both calls resolve to the
# same module (and the wrong one loses its finding).
my $root = 't/fixtures-crossfile-pkg';
my $tmp  = File::Temp->newdir(CLEANUP => 1);
my $db   = CodeQL4Perl::Database->create("$tmp", overwrite => 1, source_root => $root);
my $ex   = CodeQL4Perl::Extractor->new(db => $db);
$db->begin;
$ex->extract_tree($root, CodeQL4Perl::CLI->discover_files($root));
$db->commit;
CodeQL4Perl::Taint->new(db => $db)->run;

my $imports = $db->select_all(q{
    SELECT package, module, name FROM Import WHERE name = 'run'
    ORDER BY package});
is_deeply([ map { "$_->{package}:$_->{module}::$_->{name}" } @$imports ],
    [ 'One:Alpha::run', 'Two:Beta::run' ],
    'each package records the module it imported run() from');

my $engine = CodeQL4Perl::Engine->new(db => $db);

sub lines {
    my ($query_file) = @_;
    my $result = $engine->run_query(CodeQL4Perl::QL->parse_file($query_file));
    return [ sort { $a <=> $b } map {
        my $loc = CodeQL4Perl::Output::location_for($_);
        $loc ? $loc->{line} : 0
    } @{ $result->{rows} } ];
}

is_deeply(lines('ql/perl/security/CommandInjection.ql'), [7],
    'only One\'s call reaches the Alpha::run sink');
is_deeply(lines('ql/perl/security/PathTraversal.ql'), [],
    'Two\'s call resolves to Beta::run, which ignores its argument');

my $flows = $db->select_all(q{
    SELECT source_file, sink_file FROM TaintFlow
    WHERE kind = 'CommandInjection'});
is(scalar @$flows, 1, 'one cross-package flow is recorded');
is_deeply([ map { "$_->{source_file} -> $_->{sink_file}" } @$flows ],
    ['app.pl -> lib/Alpha.pm'],
    'the flow follows the import of the calling package');

done_testing();
