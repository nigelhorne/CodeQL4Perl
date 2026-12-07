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

# chmod MODE, LIST: every file after the mode is a path, the mode is not.
is_deeply(kinds_for('chmod(0644, $x);'), ['PathTraversal'],
    'chmod reports a tainted file');
is_deeply(kinds_for('chmod(0644, "/tmp/a", $x);'), ['PathTraversal'],
    'chmod reports a tainted file later in the list');
is_deeply(kinds_for('chmod($x, "/tmp/a");'), [],
    'chmod does not report a tainted mode');
is_deeply(kinds_for('chmod(0644, "/tmp/a", $x, "/tmp/b");'), ['PathTraversal'],
    'chmod reports a tainted file that is not the first file');
is_deeply(kinds_for('chmod();'), [],
    'chmod with no arguments reports nothing');

# utime ATIME, MTIME, LIST: the files are everything after the two times.
is_deeply(kinds_for('utime(undef, undef, $x);'), ['PathTraversal'],
    'utime reports a tainted file');
is_deeply(kinds_for('utime($x, $x, "/tmp/f");'), [],
    'utime does not report tainted times');
is_deeply(kinds_for('utime($x, $x);'), [],
    'utime with no file list reports nothing');

# printf [HANDLE] FORMAT, LIST: only the format is a sink.
is_deeply(kinds_for('printf($x);'), ['FormatString'],
    'printf reports a tainted format');
is_deeply(kinds_for('printf STDERR $x;'), ['FormatString'],
    'printf reports a tainted format after a bareword handle');
is_deeply(kinds_for('my $fh; printf $fh $x;'), ['FormatString'],
    'printf reports a tainted format after a scalar handle');
is_deeply(kinds_for('my $fh; printf {$fh} $x;'), ['FormatString'],
    'printf reports a tainted format after a block handle');
is_deeply(kinds_for('printf STDERR "%s\n", $x;'), [],
    'a tainted printf argument is not a format');
is_deeply(kinds_for('my $h = $x; printf $h "%s\n", "ok";'), [],
    'a tainted handle is not a format');
is_deeply(kinds_for('my $h = $x; printf {$h} "%s\n", "ok";'), [],
    'a tainted block handle is not a format');
is_deeply(kinds_for('printf "%s\n", "ok";'), [],
    'a literal format is clean');

done_testing;
