use strict;
use warnings;
use Test::More;
use lib 'lib';

use File::Spec;

my $perl = $^X;

sub fuzz {
    my @args = @_;
    my $cmd = join(' ', map { "'" . $_ . "'" }
        ($perl, File::Spec->catfile('tools', 'fuzz-extractor'), @args));
    my $out = qx{$cmd 2>&1};
    return ($out, $? >> 8);
}

# Every checked-in seed, including the old `$#` hang, must finish quickly.
my ($seed_out, $seed_status) = fuzz('--iterations', 0, '--timeout', 5);
is($seed_status, 0, 'the seed corpus completes without hangs or crashes');
like($seed_out, qr/\d+ case\(s\), 0 failure\(s\)/,
    'none of the seeds fail');

# A bounded deterministic mutation pass keeps the regression test cheap.
my ($mutated_out, $mutated_status) =
    fuzz('--iterations', 12, '--seed', 7, '--timeout', 5);
is($mutated_status, 0, 'mutated snippets complete without hangs or crashes');
like($mutated_out, qr/\d+ case\(s\), 0 failure\(s\)/,
    'none of the mutations fail');

done_testing();
