#!/usr/bin/perl
# Two things that used to make a method call look tainted are not taint: the
# receiver of the call, and an unrelated sub that happens to share the name.
use strict;
use warnings;
use lib 'lib';
use Widget;

my $obj = Widget->new();
my $cmd = $ENV{'CMD'};

# The object carries user input, but label() returns the object's own data:
# the receiver alone must not taint the call's result.
$obj->{last_cmd} = $cmd;
my $label = $obj->label();
system($label);

# No class defines flush(); the only sub with that name lives in lib/Flusher.pm
# and must not become the target of this method call.
$obj->flush($cmd);

# A class method call names its class, so this one does resolve.
Widget->describe($cmd);

# The positive control: the taint itself still reaches a sink.
system($cmd);
