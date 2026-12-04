#!/usr/bin/perl
# Taint crosses into helpers defined in another module of the distribution.
use strict;
use warnings;
use lib 'lib';
use Left qw(run);

my $cmd = $ENV{'CMD'};

run($cmd);              # finding: imported Left::run
Left::explicit($cmd);   # finding: explicit package

require Right;
Right::run($cmd);       # clean: Right::run ignores its argument
