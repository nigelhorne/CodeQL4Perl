#!/usr/bin/perl
# `&helper` and `&main::helper` are subroutine references, not variables.
use strict;
use warnings;

my $code = \&helper;
my $qualified = \&main::helper;

sub run {
    return &helper() + $code->();
}

sub helper { return 42 }
