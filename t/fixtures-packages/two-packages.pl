#!/usr/bin/perl
# Package variables belong to their package, not just to their file: after
# `package Bar;` the name $cmd is $Bar::cmd, unrelated to $Foo::cmd.
use strict;
use warnings;

package Foo;

our $cmd = $ENV{'CMD'};
my $lex = $ENV{'LEX'};

sub foo_run {
    system("ls $cmd");      # finding: $Foo::cmd is tainted
}

package Bar;

# No `our` here yet: this is $Bar::cmd, which was never assigned.
sub bar_run {
    system("ls $cmd");      # clean
}

our $cmd = 'safe';

sub bar_uses_own {
    system("ls $cmd");      # clean: $Bar::cmd, assigned a literal
}

sub bar_uses_lexical {
    system("ls $lex");      # finding: a file-scope lexical ignores package
}
