#!/usr/bin/perl
# The same program as t/fixtures-baseline, shifted, plus a new sink: only
# the unlink() should survive a baseline comparison.
use strict;
use warnings;

my $cmd = $ENV{'CMD'};
my $dir = $ENV{'DIR'};

system("ls $cmd");
mkdir($dir);
unlink($dir);
