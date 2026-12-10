use strict;
use warnings;
use Test::More;
use lib 'lib';

use File::Temp ();
use CodeQL4Perl::Database;
use CodeQL4Perl::Extractor;
use CodeQL4Perl::Taint;
use CodeQL4Perl::Engine;
use CodeQL4Perl::QL;
use CodeQL4Perl::Output;
use CodeQL4Perl::CLI;

# Taint follows the slot of a value it was stored in, not the whole container.
# A file path in one slot of a hash must not taint SQL assembled from another
# slot, while the slot that holds it still reaches a sink, and reading the
# whole container still carries the taint.
my $tmp = File::Temp->newdir(CLEANUP => 1);
my $root = "$tmp/src";
mkdir $root or die "mkdir $root: $!";

my %source = (
    'app.pl' => <<'PERL',
use strict;
use warnings;
use CGI;
use DBI;

my $cgi  = CGI->new;
my $name = $cgi->param('name');
my $dbh  = DBI->connect('dbi:SQLite:dbname=x.db');

my $query = {};
$query->{file} = $name;

# Another slot of the same hash is not tainted by the path slot.
my $safe = 'SELECT * FROM users WHERE name = ' . $query->{note};
$dbh->prepare($safe);

# The slot that holds the taint still reaches SQL.
my $bad = 'SELECT * FROM users WHERE name = ' . $query->{file};
$dbh->prepare($bad);

# Reading the whole hash sees the taint inside it.
my $all = join(' ', %$query);
$dbh->prepare($all);
PERL

    # The slot travels with the value across a call, in both directions.
    'subs.pl' => <<'PERL',
use strict;
use warnings;
use CGI;
use DBI;

my $cgi  = CGI->new;
my $name = $cgi->param('name');
my $dbh  = DBI->connect('dbi:SQLite:dbname=x.db');

# A parameter carries the slot it was given: the callee's read of that slot
# is tainted, a read of a sibling slot is not.
sub query_for {
    my ($q) = @_;
    my $same = 'SELECT * FROM t WHERE name = ' . $q->{file};
    $dbh->prepare($same);
    my $other = 'SELECT * FROM t WHERE id = ' . $q->{note};
    $dbh->prepare($other);
}

sub wrap {
    my ($q) = @_;
    return $q;
}

my $query = {};
$query->{file} = $name;
query_for($query);

my $wrapped = wrap($query);
my $other = 'SELECT * FROM t WHERE id = ' . $wrapped->{note};
$dbh->prepare($other);
my $same = 'SELECT * FROM t WHERE name = ' . $wrapped->{file};
$dbh->prepare($same);

# Overwriting a slot clears the taint it held; writing a sibling slot does not.
my $plan = {};
$plan->{file} = $name;
$plan->{file} = 'fixed';
$dbh->prepare('SELECT * FROM t WHERE name = ' . $plan->{file});

my $late = {};
$late->{file} = $name;
$late->{note} = 'safe';
$dbh->prepare('SELECT * FROM t WHERE name = ' . $late->{file});
PERL

    # A key chooses a slot; it is not part of the value read from it.
    'keys.pl' => <<'PERL',
use strict;
use warnings;
use CGI;
use DBI;

my $cgi  = CGI->new;
my $name = $cgi->param('name');
my $dbh  = DBI->connect('dbi:SQLite:dbname=x.db');

# A tainted key names the slot; what the slot holds is not tainted.
my %store = (file => 'fixed');
my $key = $name;
my $safe = 'SELECT * FROM t WHERE name = ' . $store{$key};
$dbh->prepare($safe);

# A tainted value stored in the slot the key names still reaches the sink.
my %boxes;
$boxes{$key} = $name;
my $still = 'SELECT * FROM t WHERE name = ' . $boxes{$key};
$dbh->prepare($still);
PERL

    # A read through a tainted container still taints the value it reads: a
    # slot's taint comes from what the container holds, and no key is involved
    # here, so skipping keys must not hide these flows.
    'env.pl' => <<'PERL',
use strict;
use warnings;
use DBI;

my $dbh = DBI->connect('dbi:SQLite:dbname=x.db');

# A slot of the tainted %ENV still reaches SQL.
my $path = 'SELECT * FROM t WHERE name = ' . $ENV{PATH};
$dbh->prepare($path);

# The same read inside a string.
my $home = "SELECT * FROM t WHERE name = $ENV{HOME}";
$dbh->prepare($home);

# An element of the tainted @ARGV still reaches SQL.
my $arg = 'SELECT * FROM t WHERE name = ' . $ARGV[0];
$dbh->prepare($arg);

# The same read inside a string.
my $second = "SELECT * FROM t WHERE name = $ARGV[1]";
$dbh->prepare($second);
PERL
);

for my $name (sort keys %source) {
    open my $fh, '>', "$root/$name" or die "$root/$name: $!";
    print {$fh} $source{$name};
    close $fh or die "close $name: $!";
}

my $db = CodeQL4Perl::Database->create("$tmp/db", overwrite => 1,
    source_root => $root);
my $ex = CodeQL4Perl::Extractor->new(db => $db);
$db->begin;
$ex->extract_tree($root, CodeQL4Perl::CLI->discover_files($root));
$db->commit;
CodeQL4Perl::Taint->new(db => $db)->run;

my $engine = CodeQL4Perl::Engine->new(db => $db);
my $result = $engine->run_query(
    CodeQL4Perl::QL->parse_file('ql/perl/security/SqlInjection.ql'));

my @got = sort map {
    my $loc = CodeQL4Perl::Output::location_for($_);
    $loc ? (split m{/}, $loc->{file})[-1] . ':' . $loc->{line} : '?'
} @{ $result->{rows} };

is_deeply(\@got, ['app.pl:19', 'app.pl:23', 'env.pl:13', 'env.pl:17',
                  'env.pl:21', 'env.pl:9', 'keys.pl:20', 'subs.pl:15',
                  'subs.pl:33', 'subs.pl:44'],
    'only the tainted slot and whole-hash reads reach prepare()');
ok((grep { $_ eq 'env.pl:9' } @got),
    'a slot of the tainted %ENV still reaches the sink');
ok((grep { $_ eq 'env.pl:13' } @got),
    'a slot of %ENV interpolated into a string still reaches the sink');
ok((grep { $_ eq 'env.pl:17' } @got),
    'an element of the tainted @ARGV still reaches the sink');
ok((grep { $_ eq 'env.pl:21' } @got),
    'an element of @ARGV interpolated into a string still reaches the sink');
ok(!(grep { $_ eq 'keys.pl:14' } @got),
    'a tainted subscript key does not taint the value it selects');
ok(!(grep { $_ eq 'app.pl:15' } @got),
    'another slot of the same hash is not tainted');
ok(!(grep { $_ eq 'subs.pl:17' } @got),
    'a sibling slot is not tainted through a parameter');
ok(!(grep { $_ eq 'subs.pl:31' } @got),
    'a sibling slot is not tainted through a return value');
ok(!(grep { $_ eq 'subs.pl:39' } @got),
    'an untainted later assignment to the slot clears the older taint');

done_testing;
