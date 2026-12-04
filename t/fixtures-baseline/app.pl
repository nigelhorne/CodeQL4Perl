#!/usr/bin/perl
use strict;
use warnings;

my $cmd = $ENV{'CMD'};
my $dir = $ENV{'DIR'};

system("ls $cmd");
mkdir($dir);
