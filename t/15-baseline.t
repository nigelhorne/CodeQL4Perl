use strict;
use warnings;
use Test::More;
use lib 'lib';

use File::Temp ();
use File::Spec;
use JSON::PP;
use CodeQL4Perl::CLI;

# `--baseline previous.sarif` hides findings already present in the earlier
# log. Fingerprints are built from query id, file, message and occurrence, so
# moving a finding down the file must not make it look new.
my $tmp = File::Temp->newdir(CLEANUP => 1);

sub run_cli {
    my @args = @_;
    open my $saved, '>&', \*STDERR or die "dup STDERR: $!";
    open STDERR, '>', File::Spec->devnull or die "devnull: $!";
    my $status = CodeQL4Perl::CLI->run(@args);
    open STDERR, '>&', $saved or die "restore STDERR: $!";
    close $saved;
    return $status;
}

sub analyze_sarif {
    my ($name, $root, @extra) = @_;
    my $db = "$tmp/$name-db";
    my $status = run_cli('database', 'create', $db,
        '--source-root', $root, '--overwrite', '--quiet');
    die "database create failed for $root" if $status;
    my $out = "$tmp/$name.sarif";
    $status = run_cli('database', 'analyze', $db,
        '--format', 'sarif', '-o', $out, @extra);
    die "database analyze failed for $root" if $status;
    return $out;
}

sub results {
    my ($file) = @_;
    open my $fh, '<', $file or die "cannot read $file: $!";
    local $/;
    my $text = <$fh>;
    close $fh;
    my $data = JSON::PP->new->utf8->decode($text);
    my @all;
    push @all, @{ $_->{results} || [] } for @{ $data->{runs} || [] };
    return \@all;
}

sub fingerprints {
    my ($file) = @_;
    return {
        map {
            $_->{message}{text} => $_->{partialFingerprints}{'codeql4perl/v1'}
        } @{ results($file) }
    };
}

my $baseline = analyze_sarif('baseline', 't/fixtures-baseline');
is(scalar @{ results($baseline) }, 2, 'the baseline SARIF has both findings');

my $shifted = analyze_sarif('shifted', 't/fixtures-baseline-shifted');
is(scalar @{ results($shifted) }, 2, 'the shifted copy still has both findings');
is_deeply(fingerprints($shifted), fingerprints($baseline),
    'fingerprints are unchanged when the line numbers move');

my $hidden = analyze_sarif('shifted-filtered', 't/fixtures-baseline-shifted',
    '--baseline', $baseline);
is(scalar @{ results($hidden) }, 0,
    '--baseline hides findings that only moved down the file');

my $fresh = analyze_sarif('new', 't/fixtures-baseline-new', '--baseline', $baseline);
my $fresh_results = results($fresh);
is(scalar @$fresh_results, 1, '--baseline keeps the genuinely new finding');
like($fresh_results->[0]{message}{text}, qr/unlink\(\)/,
    'the surviving finding is the new unlink() sink');

# Two findings with the same rule, file and message are distinguished by
# occurrence: the baseline removes the first and keeps the second.
my $dupes = analyze_sarif('dupes', 't/fixtures-baseline-dupes',
    '--baseline', $baseline);
my $dupes_results = results($dupes);
is(scalar @$dupes_results, 1, 'only one of two identical findings is new');
is($dupes_results->[0]{locations}[0]{physicalLocation}{region}{startLine}, 8,
    'the surviving duplicate is the second system() call');
my $steps = $dupes_results->[0]{codeFlows}[0]{threadFlows}[0]{locations};
is($steps->[-1]{location}{physicalLocation}{region}{startLine}, 8,
    'the code flow stays aligned with the surviving row');

# A result is also matched by place.  Rewriting the baseline's messages stands
# in for the analysis reporting a different dataflow witness for the same sink
# (same query, file, line and column): the fingerprint changes, the finding
# does not.
{
    open my $fh, '<', $baseline or die "cannot read $baseline: $!";
    local $/;
    my $data = JSON::PP->new->utf8->decode(<$fh>);
    close $fh;
    for my $run (@{ $data->{runs} || [] }) {
        for my $result (@{ $run->{results} || [] }) {
            $result->{message}{text} =~ s/user input '[^']*'/user input 'a different source'/;
        }
    }
    my $renamed = "$tmp/renamed.sarif";
    open my $out, '>', $renamed or die "cannot write $renamed: $!";
    print {$out} JSON::PP->new->utf8->canonical->encode($data);
    close $out;

    my $same = analyze_sarif('renamed-filtered', 't/fixtures-baseline',
        '--baseline', $renamed);
    is(scalar @{ results($same) }, 0,
        '--baseline matches a finding whose reported witness changed');
}

done_testing();
