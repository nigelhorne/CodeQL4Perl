use strict;
use warnings;
use Test::More;
use lib 'lib';

use File::Temp ();
use CodeQL4Perl::Database;
use CodeQL4Perl::QL;
use CodeQL4Perl::Engine;

my $tmp = File::Temp->newdir(CLEANUP => 1);
my $db  = CodeQL4Perl::Database->create("$tmp", overwrite => 1);
my $dbh = $db->dbh;

sub ql_hash {
    my ($name) = @_;
    return "/**
 * \@name $name
 * \@description A test query
"
         . " * \@kind problem
 * \@id test/$name
 */
";
}

# --- metadata ----------------------------------------------------------
my $query = CodeQL4Perl::QL->parse_text(ql_hash('basic') . <<'QL');
from Call c
where c.name = "system"
select c, "system() called"
QL
is($query->{meta}{id}, 'test/basic', 'query id parsed');
is($query->{meta}{kind}, 'problem', 'kind parsed');
is(scalar @{ $query->{from} }, 1, 'one from declaration');
is($query->{from}[0]{rel}, 'Call', 'relation name parsed');
is($query->{from}[0]{var}, 'c', 'variable name parsed');
is(scalar @{ $query->{select} }, 2, 'two select columns');

# QLDoc wraps long tags over several lines, which belong to the same tag.
my $wrapped = CodeQL4Perl::QL->parse_text(<<'QL');
/**
 * @name Wrapped
 * @description First line of the description
 *              and its second line.
 * @kind problem
 * @id test/wrapped
 */
from Call c
select c, "m"
QL
is($wrapped->{meta}{description}, 'First line of the description and its second line.',
    'a wrapped @description is joined into one line');

eval { CodeQL4Perl::QL->parse_text("/** \@name No metadata */\nfrom Call c\nselect c, \"x\"") };
like($@, qr/missing \@(?:id|description)/, 'incomplete metadata is rejected');

eval { CodeQL4Perl::QL->parse_text("from Call c\nselect c, \"x\"") };
like($@, qr/QLDoc metadata/, 'missing metadata block is rejected');

# --- compilation -------------------------------------------------------
my $compiled = CodeQL4Perl::QL->compile($query, $dbh);
like($compiled->{sql}, qr/FROM Call AS c/, 'compiled to SQL over the relation view');
like($compiled->{sql}, qr/WHERE/, 'where clause compiled');
is_deeply($compiled->{columns}, ['node', 'string'], 'column types inferred');

my $badrel = CodeQL4Perl::QL->parse_text(ql_hash('badrel') . q{from NoSuchRelation x select x, "m"});
eval { CodeQL4Perl::QL->compile($badrel, $dbh) };
like($@, qr/unknown relation 'NoSuchRelation'/, 'unknown relation rejected');

my $badcol = CodeQL4Perl::QL->parse_text(ql_hash('badcol') . q{from Call c select c.nosuch, "m"});
eval { CodeQL4Perl::QL->compile($badcol, $dbh) };
like($@, qr/relation Call has no column 'nosuch'/, 'unknown column rejected');
like($@, qr/available columns:/, 'the error lists available columns');

my $badfn = CodeQL4Perl::QL->parse_text(ql_hash('badfn') . q{from Call c where nosuchfn(c) select c, "m"});
eval { CodeQL4Perl::QL->compile($badfn, $dbh) };
like($@, qr/unknown function 'nosuchfn'/, 'unknown function rejected');

# --- execution ---------------------------------------------------------
my $engine = CodeQL4Perl::Engine->new(db => $db);

my $count = $engine->run_query(
    CodeQL4Perl::QL->parse_text(ql_hash('count') . <<'QL'));
from Call c
where c.name in ("system", "exec", "qx", "readpipe", "open")
select c, "shell-ish call " + c.name
QL
ok(ref $count->{rows} eq 'ARRAY', 'query executes');

my $funcs = CodeQL4Perl::QL->parse_text(ql_hash('funcs') . <<'QL');
from Call c
where matches(c.name, "^s") and not contains(c.name, "x")
select c, "call " + c.name + " at line " + line(c) + " of " + file(c)
QL
my $res = $engine->run_query($funcs);
ok(ref $res->{rows} eq 'ARRAY', 'functions text(), file(), line(), matches() and contains() work');

my $flowq = CodeQL4Perl::QL->parse_text(ql_hash('flow') . <<'QL');
from Call c, Call d
where flowsTo(c.node, d.node)
select c, d, "flow"
QL
ok(ref $engine->run_query($flowq)->{rows} eq 'ARRAY', 'flowsTo() compiles and runs');

my $metric = CodeQL4Perl::QL->parse_text(<<'QL');
/**
 * @name Metrics
 * @description Database metrics
 * @kind metric
 * @id test/metrics
 */
from Metric m
select m.name, m.value
QL
is($metric->{meta}{kind}, 'metric', 'metric kind parsed');
$db->set_metric('files', 1);
my $rows = $engine->run_query($metric)->{rows};
ok(scalar @$rows > 0, 'metric query returns rows');

# --- errors ------------------------------------------------------------
eval { CodeQL4Perl::QL->parse_text(ql_hash('broken') . "from Call c\nselect c,") };
ok($@, 'truncated query is rejected');

eval { CodeQL4Perl::QL->parse_text(ql_hash('nofrom') . "select 1") };
like($@, qr/no 'from' clause/, 'missing from clause is rejected');

$db->finish;
done_testing();
