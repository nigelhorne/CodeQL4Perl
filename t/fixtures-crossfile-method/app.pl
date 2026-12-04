#!/usr/bin/perl
# A method call on an object made in this file reaches a sink in its class.
use strict;
use warnings;
use lib 'lib';
use Widget;

my $cmd = $ENV{'CMD'};
my $obj = Widget->new();
$obj->store($cmd);

my $cache = bless {}, 'Cache';
$cache->write($cmd);
