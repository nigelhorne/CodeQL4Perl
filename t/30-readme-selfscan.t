use strict;
use warnings;
use Test::More;
use lib 'lib';

use File::Temp ();
use File::Spec;
use FindBin ();

# The README describes what a scan of lib/ reports: the line count and every
# finding with its location.  This test runs that scan and compares the
# result with the README, so a change in lib/ cannot leave the description
# stale.

my $root = File::Spec->rel2abs(
    File::Spec->catdir($FindBin::Bin, File::Spec->updir));
chdir $root or die "chdir $root: $!";

my $perl   = $^X;
my $script = File::Spec->catfile('bin', 'codeql4perl');

sub cli {
    my @args = @_;
    my $cmd = join ' ', map { "'$_'" } ($perl, '-Ilib', $script, @args);
    my $out = qx{$cmd 2>&1};
    return ($out, $? >> 8);
}

my $tmp = File::Temp->newdir(CLEANUP => 1);
my $db  = "$tmp/perl-db";

my ($created, $create_status)
    = cli('database', 'create', $db, '--source-root', 'lib');
is($create_status, 0, 'scanning lib/ succeeds');

my ($lines) = $created =~ /^\s+lines\s+(\d+)\s*$/m;
ok(defined $lines, 'the scan reports a line count');

my ($report) = cli('database', 'analyze', $db);
my @found;
for my $line (split /\n/, $report) {
    next unless $line =~ /^(\S+?\.pm):(\d+):\d+: (?:error|warning|note): /;
    push @found, "$1:$2";
}
@found = sort @found;

open my $fh, '<', 'README.md' or die "cannot read README.md: $!\n";
my $readme = do { local $/; <$fh> };
close $fh;

my ($para) = $readme =~ /(Runs on its own source.*?)(?=\n\n)/s;
ok($para, 'the README describes a self-scan of lib/');

# "extracts 6,555 lines of Perl" -- the figure database create reports.
my ($stated_lines) = ($para // '') =~ /extracts ([\d,]+) lines/;
(my $plain_lines = $stated_lines // '') =~ s/,//g;
is($plain_lines, $lines // '', 'README line count matches the scan');

# "reports three findings" -- the number of results database analyze prints.
my %WORD = (
    no => 0, zero => 0,
    one => 1, two => 2, three => 3, four => 4, five => 5,
    six => 6, seven => 7, eight => 8, nine => 9, ten => 10,
);
my ($count_text) = ($para // '') =~ /reports (\w+) findings/;
my $stated_count
    = defined $count_text && $count_text =~ /^\d+$/ ? $count_text
    : defined $count_text                          ? $WORD{ lc $count_text }
    :                                                undef;
is($stated_count // 'none', scalar @found,
    'README finding count matches the scan');

# The findings sentence names each location: "... (`CodeQL4Perl/CLI.pm:407`),
# ... (`CLI.pm:452`), ...".  Prose later in the paragraph cites a location that
# is not a finding, so only this sentence is read.
my ($sentence) = ($para // '') =~ /(reports\b.*?\.)(?=\s|\z)/s;
my @stated;
while (($sentence // '') =~ /`?(?:CodeQL4Perl\/)?([\w.-]+\.pm):(\d+)`?/g) {
    push @stated, "CodeQL4Perl/$1:$2";
}
@stated = sort @stated;

is_deeply(\@stated, \@found,
    'README self-scan findings and locations match the scan')
    or diag("Update the self-scan paragraph in README.md to:\n"
        . "  lines: $lines\n"
        . join('', map { "  $_\n" } @found));

done_testing();
