#!/usr/bin/perl
# Inline `# codeql4perl-ignore [query-id]` comments silence sinks on their
# own line, or on the next line when the comment stands alone.
use strict;
use warnings;

my $dir  = $ENV{'DIR'};
my $name = $ENV{'NAME'};

system("ls $dir");                                    # finding
system("ls $dir");   # codeql4perl-ignore [perl/command-injection]
system("ls $dir");   # codeql4perl-ignore [perl/path-traversal]

mkdir($dir);         # codeql4perl-ignore
mkdir($name);        # finding
# codeql4perl-ignore [perl/path-traversal]
mkdir($name);

# codeql4perl-ignore [perl/command-injection]
mkdir($name);        # finding: the id does not silence a path sink

# codeql4perl-ignore [perl/hardcoded-credentials]
my $password = 'hunter2';
my $api_key  = 'AKIAIOSFODNN7EXAMPLE';
my $secret   = 'letmein';   # codeql4perl-ignore
my $auth_token = 'letmein';   # codeql4perl-ignore [perl/path-traversal]
