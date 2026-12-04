#!/usr/bin/perl
# A deliberately vulnerable CGI-style script used by the test suite.
use strict;
use warnings;
use CGI;
use DBI;

my $cgi = CGI->new;
my $name = $cgi->param('name');
my $dir  = $cgi->param('dir');

# Command injection: tainted data reaches the shell.
system("ls $dir");
my $out = `cat $dir`;
open(my $fh, "find $dir |");

# Code injection: string eval of a parameter.
eval $name;

# SQL injection: interpolated into a statement.
my $dbh = DBI->connect('dbi:SQLite:dbname=test.db');
my $sql = "SELECT * FROM users WHERE name = '$name'";
my $rows = $dbh->selectall_arrayref($sql);

# Path traversal.
open(my $data, '<', "/var/data/$name");
unlink("/tmp/$name");

# Format string.
printf($name, 1, 2);

# Regex injection / ReDoS.
my $re = qr/$name/;

# Insecure deserialization.
require Storable;
my $obj = Storable::thaw($name);

# Environment input into a command.
my $path = $ENV{PATH};
system("echo $path");

# Safe: a literal command and a 3-argument open with a validated name.
system("ls /tmp");
if ($name =~ /^[A-Za-z0-9_]+$/) {
    open(my $safe, '<', "/var/data/$name");
    system("/bin/echo", $name);
}
my $quoted = quotemeta($name);
system("echo $quoted");
