#!/usr/bin/perl
# The helper's own package defines save(), and the call site that tells the
# helper which class it received is extracted later.  Resolution must start at
# the name fallback and then move to the object's class.
use strict;
use warnings;
use lib 'lib';
use Client;

Client::main();
