package Client;
use strict;
use warnings;

use Widget;
use Cache;
use AHelper;
use Renderer;

sub main {
    my $cmd = $ENV{'CMD'};

    my $widget = Widget->new();
    AHelper::dispatch($widget, $cmd);

    my $cache = bless {}, 'Cache';
    Renderer::render($cache, $cmd);
    Renderer::render($widget, $cmd);
}

1;
