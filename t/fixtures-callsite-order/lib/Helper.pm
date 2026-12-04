package Helper;
use strict;
use warnings;

# Receives objects of two classes; the first call site in source order decides
# which class the call is dispatched to.
sub dispatch {
    my ($obj, $value) = @_;
    $obj->save($value);
}

1;
