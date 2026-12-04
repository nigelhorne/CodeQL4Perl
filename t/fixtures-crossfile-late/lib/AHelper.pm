package AHelper;
use strict;
use warnings;

sub dispatch {
    my ($obj, $value) = @_;
    $obj->save($value);
}

# Same name as the method: resolving by package name lands here before the
# caller-supplied class is known.
sub save {
    my ($self, $value) = @_;
    print STDERR "saving $value\n";
}

1;
