package Cache;
use strict;
use warnings;

sub save {
    my ($self, $value) = @_;
    system("echo $value > cache.log");
}

1;
