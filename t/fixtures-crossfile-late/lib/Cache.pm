package Cache;
use strict;
use warnings;

sub save {
    my ($self, $value) = @_;
    open(my $fh, '>', $value);
}

1;
