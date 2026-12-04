package Alpha;
use strict;
use warnings;

sub run {
    my ($cmd) = @_;
    system("ls $cmd");
}

1;
