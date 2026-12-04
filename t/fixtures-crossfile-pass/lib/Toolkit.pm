package Toolkit;
use strict;
use warnings;

sub new {
    my ($class) = @_;
    return bless {}, $class;
}

sub embed {
    my ($self, $obj, $value) = @_;
    $obj->save($value);
}

1;
