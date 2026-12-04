package Flusher;
use strict;
use warnings;

# The only sub in the project named flush.  A method call must not resolve here
# just because the name is unique.
sub flush {
    my ($self, $value) = @_;
    system($value);
}

1;
