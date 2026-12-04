my %h = (key => 'value');
my $obj = { list => [1, 2] };
my $name = 'world';
print "hello $name $h{key} $obj->{list}[0]\n";
print qq{nested @{[ $name ]} and $#$obj\n};
my $cmd = "ls \$name";
system("echo $name");
