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

# `for my $x (@list)` declares $x in the loop's own scope.  Declaring it in the
# enclosing block instead gets both directions wrong: the loop variable hides an
# outer $x for the rest of the block (missing a finding), and a later `my $x`
# is then read as the loop's variable (inventing one).
my $root = 't/fixtures-loop';
my $tmp  = File::Temp->newdir(CLEANUP => 1);
my $db   = CodeQL4Perl::Database->create("$tmp", overwrite => 1, source_root => $root);
my $ex   = CodeQL4Perl::Extractor->new(db => $db);
$db->begin;
$ex->extract_tree($root, CodeQL4Perl::CLI->discover_files($root));
$db->commit;
CodeQL4Perl::Taint->new(db => $db)->run;

# Each name is declared twice: once outside a loop, once in a loop header.
for my $name (qw($cmd $file)) {
    my $row = $db->select_all(
        'SELECT COUNT(DISTINCT scope) AS n FROM variables WHERE name = ?',
        $name)->[0];
    is($row->{n}, 2, "$name outside a loop and in a loop header are distinct variables");
}

my $engine = CodeQL4Perl::Engine->new(db => $db);

sub lines {
    my ($query_file) = @_;
    my $result = $engine->run_query(CodeQL4Perl::QL->parse_file($query_file));
    return [ sort { $a <=> $b } map {
        my $loc = CodeQL4Perl::Output::location_for($_);
        $loc ? $loc->{line} : 0
    } @{ $result->{rows} } ];
}

# The loop variable holds a literal and stays clean; the tainted outer $cmd is
# still the one used after the loop.
is_deeply(lines('ql/perl/security/CommandInjection.ql'), [14],
    'the loop variable does not hide the tainted outer variable after the loop');

# The loop runs over tainted values, so its variable is reported; the later
# `my $file` in the same block is a different, clean variable.
is_deeply(lines('ql/perl/security/PathTraversal.ql'), [20],
    'a later my $file in the same block is not the loop variable');

done_testing();
