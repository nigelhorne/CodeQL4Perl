package Pipeline;
use strict;
use warnings;

# Hard-coded credentials.
my $password = "hunter2";
my $api_key  = 'AKIAIOSFODNN7EXAMPLE';
my $db_pass  = 'letmein';

# Insecure randomness used for security-sensitive values.
my $token      = rand(1_000_000);
my $session_id = int(rand(999999));

# World-writable permissions.
chmod(0777, '/tmp/output.log');
chmod(0644, '/tmp/readable.log');

sub run_command {
    my ($arg) = @_;
    return `echo $arg`;
}

sub process {
    my ($value) = @_;
    my @args;
    push @args, $value;
    system(@args);
}

sub handle_request {
    my $input = shift;
    my $cgi   = shift;
    my $name  = $cgi->param('name');
    my $path  = "/srv/files/$name";
    return open(my $fh, '<', $path);
}

# Interprocedural: a tainted call site makes the callee's parameter tainted.
run_command(param('cmd'));
process(param('value'));

# Safe patterns that must not be reported.
open(my $literal, '<', '/etc/motd');
open(my $log, '>>', '/var/log/app.log');
my $stmt = 'SELECT * FROM t WHERE id = ?';
print $literal $stmt;
