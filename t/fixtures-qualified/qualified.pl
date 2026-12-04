#!/usr/bin/perl
# $Foo::cmd is the same package variable as $cmd under `package Foo`.
use strict;
use warnings;

package Foo;

our $cmd = $ENV{'QUALIFIED_CMD'};

sub plain_read {
    system("ls $cmd");        # finding
}

sub qualified_read {
    system("ls $Foo::cmd");   # finding: reads the same variable
}

package Bar;

sub bar_qualified_read {
    system("ls $Bar::cmd");   # clean: $Bar::cmd is never assigned
}

sub main_qualified_read {
    system("ls $main::cmd");  # clean: $main::cmd is unrelated
}
