package ZZ;
use strict;
use warnings;
use Widget;

# Extracted before AA.pm, so this call site gets the lower id even though its
# file sorts last.  The id order must not decide which class is followed.
sub go {
    my $v = $ENV{'CMD'};
    my $widget = Widget->new();
    Helper::dispatch($widget, $v);
}

1;
