package Cache;
use strict;
use warnings;

sub write {
    my ($self, $value) = @_;
    system("echo $value >> cache.log");
}

1;
