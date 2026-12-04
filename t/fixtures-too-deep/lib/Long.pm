package Long;
use strict;
use warnings;

# Twelve subroutines, so the value crosses twelve call hops before system().
sub go {
    my ($v) = @_;
    hop1($v);
}

sub hop1 {
    my ($v) = @_;
    hop2($v);
}

sub hop2 {
    my ($v) = @_;
    hop3($v);
}

sub hop3 {
    my ($v) = @_;
    hop4($v);
}

sub hop4 {
    my ($v) = @_;
    hop5($v);
}

sub hop5 {
    my ($v) = @_;
    hop6($v);
}

sub hop6 {
    my ($v) = @_;
    hop7($v);
}

sub hop7 {
    my ($v) = @_;
    hop8($v);
}

sub hop8 {
    my ($v) = @_;
    hop9($v);
}

sub hop9 {
    my ($v) = @_;
    hop10($v);
}

sub hop10 {
    my ($v) = @_;
    hop11($v);
}

sub hop11 {
    my ($v) = @_;
    system($v);
}

1;
