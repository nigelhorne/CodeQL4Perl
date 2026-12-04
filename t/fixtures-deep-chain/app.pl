#!/usr/bin/perl
# The value travels through eight subroutines before it reaches system().  The
# depth limit counts those hand-offs, not every evaluation, so the flow is
# still reported at the far end of the chain.
use strict;
use warnings;
use lib 'lib';
use Chain;

my $arg = $ENV{'ARG'};
Chain::start($arg);
