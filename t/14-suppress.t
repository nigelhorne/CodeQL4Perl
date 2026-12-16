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

# `# codeql4perl-ignore [query-id]` silences the named sink-based query on its
# line, or on the next line when the comment stands alone. A bare comment
# silences every sink on the line, and a non-matching id silences nothing.
my $root = 't/fixtures-suppress';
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

is_deeply(lines('ql/perl/security/CommandInjection.ql'), [ 10, 12 ],
    'the named id silences its sink; a bare and a wrong id do not');
is_deeply(lines('ql/perl/security/PathTraversal.ql'), [ 15, 20 ],
    'a standalone comment silences the next line, a wrong id does not');
is_deeply(lines('ql/perl/security/HardcodedCredentials.ql'), [ 24, 26 ],
    'a literal finding honours a named or bare comment, and a wrong id does not');

my $sinks = $db->select_all(
    q{SELECT kind, COUNT(*) AS n FROM taint_sinks GROUP BY kind ORDER BY kind});
is_deeply({ map { $_->{kind} => $_->{n} } @$sinks },
    { CommandInjection => 2, PathTraversal => 2 },
    'suppressed sinks never reach taint_sinks');

done_testing();
