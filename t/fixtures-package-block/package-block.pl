#!/usr/bin/perl
# `package Inner { ... }` is scoped to its block: the body belongs to Inner,
# and after the closing brace the enclosing package is current again.
use strict;
use warnings;

package Outer;

our $cmd = 'safe';

sub outer_before {
    system("ls $cmd");        # clean: $Outer::cmd, assigned a literal
}

package Inner {
    our $cmd = $ENV{'INNER_CMD'};

    sub inner_run {
        system("ls $cmd");    # finding: $Inner::cmd, inside the block
    }
}

sub outer_after {
    system("ls $cmd");        # clean: back in $Outer::cmd, not the inner one
}

sub outer_reads_inner {
    system("ls $Inner::cmd"); # finding: qualified read of the block variable
}
