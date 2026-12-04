my %h; my @a = (1, 2);
my $x = $h{key};
my $y = $a[0];
my $z = $#{ $h{key} };
my @s = @a[0, 1];
my $r = \&main::helper;
sub helper { return @_ }
my $t = $a[0] // $h{key} // 'default';
print $x, $y, $z, $r, $t;
