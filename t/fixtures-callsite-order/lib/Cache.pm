package Cache;
use strict;
use warnings;

sub new {
    return bless {}, shift;
}

sub save {
    my ($self, $value) = @_;
    open my $fh, '>', $value or die "cannot write: $!";
}

1;
