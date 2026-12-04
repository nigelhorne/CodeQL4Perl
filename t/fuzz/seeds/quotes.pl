my $a = q{single {nested} quote};
my $b = qq(double "quote" with $a);
my $c = qw(one two three);
my $d = qr/^[a-z]+$/;
my $e = 'x' =~ s/x/y/r;
print <<"END";
heredoc $a
END
