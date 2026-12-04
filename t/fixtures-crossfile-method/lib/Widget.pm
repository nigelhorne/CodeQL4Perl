package Widget;
use strict;
use warnings;

sub new {
    my ($class, %arg) = @_;
    return bless { %arg }, $class;
}

sub store {
    my ($self, $cmd) = @_;
    system("rm -rf $cmd");
}

1;
