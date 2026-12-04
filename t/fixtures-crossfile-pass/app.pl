#!/usr/bin/perl
# Objects built here are handed to helpers in other files.  The helpers call
# methods on them, so dispatch has to follow the object into those files.
use strict;
use warnings;
use lib 'lib';
use Widget;
use Cache;
use Tool;
use Toolkit;

my $cmd = $ENV{'CMD'};

my $widget = Widget->new();
Tool::store($widget, $cmd);

my $cache = bless {}, 'Cache';
my $tools = Toolkit->new();
$tools->embed($cache, $cmd);
