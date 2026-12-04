package Widget;
use strict;
use warnings;

sub new {
    return bless {}, shift;
}

sub save {
    my ($self, $value) = @_;
    system($value);
}

1;
