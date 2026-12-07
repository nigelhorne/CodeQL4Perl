use strict;
use warnings;
use Test::More;
use lib 'lib';

use File::Temp ();
use CodeQL4Perl::Database;
use CodeQL4Perl::Extractor;
use CodeQL4Perl::Taint;

# Flow kinds found for a snippet that takes $x from the command line.
sub kinds_for {
    my ($body) = @_;
    my $tmp = File::Temp->newdir(CLEANUP => 1);
    my $db  = CodeQL4Perl::Database->create("$tmp", overwrite => 1);
    my $ex  = CodeQL4Perl::Extractor->new(db => $db);
    $db->begin;
    $ex->extract_source('t.pl', "my \$x = \$ARGV[0];\n$body\n");
    $db->commit;
    CodeQL4Perl::Taint->new(db => $db)->run;
    my $rows = $db->select_all(
        'SELECT DISTINCT kind FROM taint_flows ORDER BY kind');
    return [ map { $_->{kind} } @$rows ];
}

# A sanitiser clears only the sink kinds it protects.
is_deeply(kinds_for('system(quotemeta($x));'), [],
    'quotemeta protects a shell command');
is_deeply(kinds_for('system(encode_entities($x));'), ['CommandInjection'],
    'an HTML escaper does not protect a shell command');
is_deeply(kinds_for('system(escapeHTML($x));'), ['CommandInjection'],
    'escapeHTML does not protect a shell command');
is_deeply(kinds_for('eval(int($x));'), [],
    'int protects every kind');
is_deeply(kinds_for('eval(quotemeta($x));'), ['CodeInjection'],
    'quotemeta does not protect eval');
is_deeply(kinds_for('eval(uri_escape($x));'), ['CodeInjection'],
    'uri_escape does not protect eval');
is_deeply(kinds_for('unlink(basename($x));'), [],
    'basename protects a path');
is_deeply(kinds_for('system(basename($x));'), ['CommandInjection'],
    'basename does not protect a shell command');
is_deeply(kinds_for('$dbh->do(uri_escape($x));'), [],
    'uri_escape protects a SQL statement');

# One value, two sinks: only the unprotected sink reports.
is_deeply(
    kinds_for('my $q = basename($x); unlink($q); system($q);'),
    ['CommandInjection'],
    'a sanitised variable is clear for one sink kind and tainted for another');

# The sanitiser table and its helpers.
is(CodeQL4Perl::Extractor::sanitizer_kinds('int'), '*', 'int covers all kinds');
is(CodeQL4Perl::Extractor::sanitizer_kinds('basename'), 'PathTraversal',
    'basename covers paths only');
ok(!defined CodeQL4Perl::Extractor::sanitizer_kinds('encode_entities'),
    'an HTML escaper is not a sanitiser for these sinks');
ok(CodeQL4Perl::Extractor::sanitizes_kind(1, undef, 'SqlInjection'),
    'a flag with no kind list protects every kind');
ok(!CodeQL4Perl::Extractor::sanitizes_kind(0, '*', 'SqlInjection'),
    'an unset flag protects nothing');

# utime ATIME, MTIME, LIST: the files are the arguments after the times.
is_deeply(kinds_for('utime(undef, undef, $x);'), ['PathTraversal'],
    'utime reports a tainted file');
is_deeply(kinds_for('utime($x, $x, "/tmp/f");'), [],
    'utime does not report tainted times');

done_testing;
