package Thing;

sub new { bless {}, shift }
sub run { my ($self, $cmd) = @_; system("ls $cmd") }

package main;

my $t = Thing->new;
$t->run($ENV{CMD});
