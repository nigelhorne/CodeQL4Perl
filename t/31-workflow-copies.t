use strict;
use warnings;
use Test::More;
use lib 'lib';

use File::Path qw(make_path);
use File::Spec;
use File::Temp ();

# tools/check-workflow-copies compares a checkout's copy of
# .github/workflows/codeql4perl.yml with this repository's file.  It must pass
# a copy that matches and fail a copy that an edit, a missing final newline or
# no copy at all has left behind.  These tests build each case in a temporary
# directory and check the report and the exit status.

my $tool     = File::Spec->catfile('tools', 'check-workflow-copies');
my $relative = File::Spec->catfile('.github', 'workflows', 'codeql4perl.yml');
my $tmp      = File::Temp->newdir(CLEANUP => 1);

ok(-r $tool, "$tool is readable") or BAIL_OUT('cannot read the tool');
ok(-r $relative, "$relative is readable")
    or BAIL_OUT('cannot read the workflow');

sub slurp {
    my ($path) = @_;
    open my $fh, '<', $path or die "cannot read $path: $!\n";
    binmode $fh;
    local $/;
    my $text = <$fh>;
    close $fh;
    return $text;
}

sub spew {
    my ($path, $text) = @_;
    open my $fh, '>', $path or die "cannot write $path: $!\n";
    binmode $fh;
    print {$fh} $text;
    close $fh or die "cannot write $path: $!\n";
    return;
}

# Run the tool on the named checkouts and return its report and status.
sub check {
    my @repos = @_;
    my $cmd = join ' ', map { "'$_'" } ($^X, $tool, @repos);
    my $out = qx{$cmd 2>&1};
    return ($out, $? >> 8);
}

# A checkout that holds the given text as its copy.
sub checkout {
    my ($name, $text) = @_;
    my $repo = File::Spec->catdir("$tmp", $name);
    my $dir  = File::Spec->catdir($repo, '.github', 'workflows');
    make_path($dir);
    spew(File::Spec->catfile($dir, 'codeql4perl.yml'), $text);
    return $repo;
}

my $want = slurp($relative);

# --- a copy that matches -------------------------------------------------
# A checkout that copied the current file passes.

my $match = checkout('match', $want);
my ($match_out, $match_status) = check($match);
is($match_status, 0, 'a copy that matches exits 0');
like($match_out, qr/^match\s+\Q$match\E$/m, 'it reports the copy as a match');
like($match_out, qr/Every copy matches/, 'it says every copy matches');

# --- an edited copy ------------------------------------------------------
# An edit at the top of the copy makes it differ on line 1, so the report
# names the line and the check fails.

my $edited_text = "## copied here and changed\n$want";
my $edited      = checkout('edited', $edited_text);
my ($edited_out, $edited_status) = check($edited);
is($edited_status, 1, 'an edited copy exits 1');
like($edited_out, qr/^DIFFERS\s+\Q$edited\E, first at line 1$/m,
    'it reports the edited copy and the line it differs on');
like($edited_out, qr/^  here: /m, 'it shows this repository\'s line');
like($edited_out, qr/^  copy: /m, 'it shows the copy\'s line');

# --- a copy without its final newline -----------------------------------
# The lines are the same but the bytes are not, so the check fails and says
# that the bytes differ.

my $same_lines = $want;
$same_lines =~ s/\n\z//;
ok($same_lines ne $want, 'the workflow ends with a newline');

my $unterminated = checkout('unterminated', $same_lines);
my ($unterminated_out, $unterminated_status) = check($unterminated);
is($unterminated_status, 1, 'a copy without its final newline exits 1');
like($unterminated_out, qr/^DIFFERS\s+\Q$unterminated\E/m,
    'it reports the copy without its final newline');
like($unterminated_out, qr/\(same lines\)/, 'it says the lines are the same');
like($unterminated_out, qr/\(different bytes\)/,
    'it says the bytes are different');

# --- a named checkout with no copy --------------------------------------
# A repository named on the command line must hold a copy, so a checkout
# without one fails.

my $absent = File::Spec->catdir("$tmp", 'absent');
make_path($absent);
my ($absent_out, $absent_status) = check($absent);
is($absent_status, 1, 'a named repository with no copy exits 1');
like($absent_out,
    qr/^MISSING\s+\Q$absent\E has no \Q$relative\E$/m,
    'it reports the named repository as missing its copy');

done_testing();
