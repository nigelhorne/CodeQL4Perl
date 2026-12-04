package Chain;
use strict;
use warnings;

# Each call to the next subroutine is one interprocedural hop.
sub start {
    my ($v) = @_;
    step1($v);
}

sub step1 {
    my ($v) = @_;
    step2($v);
}

sub step2 {
    my ($v) = @_;
    step3($v);
}

sub step3 {
    my ($v) = @_;
    step4($v);
}

sub step4 {
    my ($v) = @_;
    step5($v);
}

sub step5 {
    my ($v) = @_;
    step6($v);
}

sub step6 {
    my ($v) = @_;
    step7($v);
}

sub step7 {
    my ($v) = @_;
    system($v);
}

1;
