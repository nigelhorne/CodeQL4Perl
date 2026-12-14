#!/usr/bin/perl
# Patterns that are safe and must not produce findings.
use strict;
use warnings;
use CGI;
use DBI;

my $cgi  = CGI->new;
my $name = $cgi->param('name');

# A literal command.
system('ls /tmp');

# Bound parameters, not interpolation.
my $dbh = DBI->connect('dbi:SQLite:dbname=x.db');
my $sth = $dbh->prepare('SELECT * FROM users WHERE name = ?');
$sth->execute($name);

# Quotemeta before building a path, and a three-argument open.
my $quoted = quotemeta($name);
open(my $fh, '<', "/var/data/$quoted");

# The name is validated before use.
if ($name =~ /^\d+$/) {
    system("ping -c 1 $name");
}

# Integers are safe to interpolate.
my $count = int($name);
system("sleep $count");

# Credentials come from the environment, not from source.
my $password = $ENV{APP_PASSWORD};
my $token    = $ENV{APP_TOKEN};

# Not world-writable.
chmod(0644, '/tmp/app');

# Format string is a literal.
printf("%s\n", $name);

my $row = $cgi->param('row');
print "row: $row\n";

# A regex named after a key describes the shape of a key, not a key.
my $api_key_re = qr/^[A-Za-z0-9_\-]{1,128}\z/;
