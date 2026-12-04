#!/usr/bin/perl
# Option-parser values are user input: GetOptions('file=s' => \$file) leaves
# the value in $file, and the reference argument alone must not hide it.
use strict;
use warnings;
use Getopt::Long;

my ($out, @wanted);
my %opts;

GetOptions(
    'output=s'  => \$out,
    'sibling=s' => \@wanted,
    'dir=s'     => \$opts{dir},
) or die "usage: $0\n";

open(my $fh, '>', $out) or die "cannot write: $!";      # path traversal
unlink($opts{dir});                                      # path traversal

for my $w (@wanted) {
    system("ls $w");                                     # command injection
}

# Values that did not come from the command line stay clean.
my $fixed = '/etc/motd';
open(my $in, '<', $fixed) or die "cannot read: $!";
