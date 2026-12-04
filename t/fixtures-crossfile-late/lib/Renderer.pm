package Renderer;
use strict;
use warnings;

# Receives objects of more than one class; the first call site in source order
# decides which class the context-insensitive model follows.
sub render {
    my ($obj, $value) = @_;
    $obj->save($value);
}

1;
