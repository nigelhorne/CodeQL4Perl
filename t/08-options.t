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

# GetOptions('file=s' => \$file) puts a command-line value into $file.  The
# argument the call graph sees is only a reference, so the extractor models the
# fill as an assignment from @ARGV.  The same fixture has a file-scope return,
# which used to make the taint pass warn about an undefined sub.
my $root = 't/fixtures-options';
my $tmp  = File::Temp->newdir(CLEANUP => 1);
my $db   = CodeQL4Perl::Database->create("$tmp", overwrite => 1, source_root => $root);
my $ex   = CodeQL4Perl::Extractor->new(db => $db);

my @warnings;
{
    local $SIG{__WARN__} = sub { push @warnings, $_[0] };
    $db->begin;
    $ex->extract_tree($root, CodeQL4Perl::CLI->discover_files($root));
    $db->commit;
    CodeQL4Perl::Taint->new(db => $db)->run;
}
is_deeply(\@warnings, [], 'a file-scope return does not warn during taint analysis');

my $engine = CodeQL4Perl::Engine->new(db => $db);

sub lines {
    my ($query_file) = @_;
    my $result = $engine->run_query(CodeQL4Perl::QL->parse_file($query_file));
    return [ sort { $a <=> $b } map {
        my $loc = CodeQL4Perl::Output::location_for($_);
        $loc ? $loc->{line} : 0
    } @{ $result->{rows} } ];
}

# open(my $fh, '>', $out) and unlink($opts{dir}): both values came from options.
is_deeply(lines('ql/perl/security/PathTraversal.ql'), [ 17, 18 ],
    'option values reach open() and unlink()');

# system("ls $w") where $w comes from an array option.
is_deeply(lines('ql/perl/security/CommandInjection.ql'), [ 21 ],
    'an array option value reaches system()');

# A value that never came from the command line stays clean.
my $flows = $db->select_all('SELECT COUNT(*) AS n FROM taint_flows')->[0]{n};
is($flows, 3, 'exactly the three tainted flows are reported');

done_testing();
