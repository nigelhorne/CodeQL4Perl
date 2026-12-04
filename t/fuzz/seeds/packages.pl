package Foo {
    our $cmd = 'safe';
    sub run { system("ls $cmd") }
}

package Bar;

our $cmd = $ENV{CMD};

sub run { system("ls $cmd") }

1;
