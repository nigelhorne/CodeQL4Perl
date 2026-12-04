#!/usr/bin/perl
# Same-named variables in different lexical scopes.  Each `my` below belongs
# to a different scope, so taint must not leak between them.
use strict;
use warnings;
use CGI;

my $cgi = CGI->new;

sub leaky_source {
    my $target = $cgi->param('t');      # lexical of this sub, tainted
    system("ls $target");               # finding
}

sub unrelated {
    # No `my $target` here: this is the package variable main::$target, not the
    # lexical declared in leaky_source, so it carries no taint.
    system("ls $target");               # no finding
}

sub two_lexicals {
    my $cmd = $cgi->param('cmd');       # tainted lexical
    system($cmd);                       # finding
}

sub another_lexical {
    my $cmd = 'ls -l';                  # separate lexical, literal
    system($cmd);                       # no finding
}

sub block_scope {
    if (1) {
        my $inner = $cgi->param('i');   # lexical of the if block
        system("echo $inner");          # finding
    }
    system("echo $inner");              # no finding: $inner is out of scope
}

sub shadowing {
    my $v = $cgi->param('v');           # tainted outer lexical
    {
        my $v = 'safe';                 # inner lexical shadows the outer one
        system("echo $v");              # no finding
    }
    system("echo $v");                  # finding: the outer $v is still tainted
}

sub package_var {
    our $path;                          # package variable, shared by the file
    $path = $cgi->param('p');
}

sub package_user {
    system("ls $path");                 # finding: the package variable is tainted
}

1;
