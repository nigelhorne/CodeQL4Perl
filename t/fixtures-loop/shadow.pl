#!/usr/bin/perl
# `for my $x (...)`: $x lives in the loop's own scope.  It must not hide an
# outer $x after the loop, and a later `my $x` in the same block is a
# different variable.
use strict;
use warnings;

sub outer_survives_loop {
    my $cmd = $ENV{'CMD'};
    my @safe = ('one', 'two');
    for my $cmd (@safe) {
        system("ls $cmd");              # clean: the loop variable is a literal
    }
    system("ls $cmd");                  # finding: the outer $cmd again
}

sub later_declaration_is_distinct {
    my @files = ($ENV{'FILE'});
    for my $file (@files) {
        open(my $fh, '<', $file) or die;    # finding: the loop variable
    }
    my $file = '/etc/motd';
    open(my $fh, '<', $file) or die;        # clean: a later variable
}
