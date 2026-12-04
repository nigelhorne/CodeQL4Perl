#!/usr/bin/perl
# The same program as t/fixtures-baseline, with its findings shifted down.
# A baseline must recognise them despite the line numbers changing.
use strict;
use warnings;

my $cmd = $ENV{'CMD'};
my $dir = $ENV{'DIR'};

system("ls $cmd");
mkdir($dir);
