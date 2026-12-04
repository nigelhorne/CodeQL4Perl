#!/usr/bin/perl
# Twelve subroutine hand-offs: one more than the depth limit follows, so the
# sink at the far end is not reported.
use strict;
use warnings;
use lib 'lib';
use Long;

my $arg = $ENV{'ARG'};
Long::go($arg);
