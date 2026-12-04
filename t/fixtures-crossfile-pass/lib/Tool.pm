package Tool;
use strict;
use warnings;

sub store {
    my ($obj, $value) = @_;
    $obj->save($value);
}

1;
