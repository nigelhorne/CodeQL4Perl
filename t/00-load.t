use strict;
use warnings;
use Test::More;

use_ok('CodeQL4Perl');
use_ok('CodeQL4Perl::Schema');
use_ok('CodeQL4Perl::Database');
use_ok('CodeQL4Perl::Interpolate');
use_ok('CodeQL4Perl::Extractor');
use_ok('CodeQL4Perl::Taint');
use_ok('CodeQL4Perl::QL');
use_ok('CodeQL4Perl::Engine');
use_ok('CodeQL4Perl::Output');
use_ok('CodeQL4Perl::CLI');

is($CodeQL4Perl::VERSION, $CodeQL4Perl::CLI::VERSION, 'version is consistent');

my @relations = @{ CodeQL4Perl::Schema::relations() };
ok(scalar @relations >= 15, 'schema exposes its relations');
ok(CodeQL4Perl::Schema::is_relation('Call'), 'Call is a relation');
ok(CodeQL4Perl::Schema::is_relation('TaintFlow'), 'TaintFlow is a relation');
ok(!CodeQL4Perl::Schema::is_relation('NoSuchRelation'), 'unknown relation is rejected');

my @pack = @{ CodeQL4Perl::CLI->default_pack_dirs };
ok(-d $pack[0], "default query pack exists at $pack[0]");
opendir my $dh, $pack[0] or die $!;
my @queries = grep { /\.ql$/ } readdir $dh;
closedir $dh;
is(scalar @queries, 11, 'security pack has eleven queries');

done_testing();
