package AA;
use strict;
use warnings;
use Cache;

# Extracted last, so this call site has the higher id, but its file sorts first
# and it is the one whose class must be followed.
sub go {
    my $v = $ENV{'OPT'};
    my $cache = Cache->new();
    Helper::dispatch($cache, $v);
}

1;
