package Left;
use strict;
use warnings;

sub run {
    my ($cmd) = @_;
    system("ls $cmd");
}

sub explicit {
    my ($cmd) = @_;
    system("ls $cmd");
}

1;
