package Widget;
use strict;
use warnings;

sub new {
    return bless {}, shift;
}

# Reads nothing from outside; a tainted object does not make this tainted.
sub label {
    return 'widget';
}

# `Widget->describe(...)` names its class in the call itself.
sub describe {
    my ($class, $value) = @_;
    system($value);
}

1;
