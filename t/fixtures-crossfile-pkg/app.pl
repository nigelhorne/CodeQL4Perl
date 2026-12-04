#!/usr/bin/perl
# Two packages in one file import different run() helpers.
use strict;
use warnings;
use lib 'lib';

package One;
use Alpha qw(run);
our $cmd = $ENV{'CMD'};
run($cmd);              # finding: One imported Alpha::run

package Two;
use Beta qw(run);
our $cmd = $ENV{'CMD'};
run($cmd);              # clean: Two imported Beta::run, which ignores its argument

1;
