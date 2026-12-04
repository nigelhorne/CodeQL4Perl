#!/usr/bin/perl
# A file-scope return has no enclosing sub; the taint pass must not warn.
use strict;
use warnings;
return unless caller;
my $value = $ENV{'VALUE'};
print $value;
