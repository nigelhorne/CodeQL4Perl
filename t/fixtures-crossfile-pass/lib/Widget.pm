package Widget;
use strict;
use warnings;

sub new {
    my ($class, %arg) = @_;
    return bless { %arg }, $class;
}

sub save {
    my ($self, $value) = @_;
    system("rm -rf $value");
}

1;
