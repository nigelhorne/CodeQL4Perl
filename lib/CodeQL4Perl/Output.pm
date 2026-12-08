package CodeQL4Perl::Output;

# Rendering of query results as text, CSV, JSON or SARIF 2.1.0.
#
# SARIF is what CodeQL produces by default and what code scanning consumes,
# so a CodeQL4Perl result is usable anywhere a CodeQL result is.

use strict;
use warnings;

use JSON::PP;
use Digest::MD5 qw(md5_hex);

our $VERSION = '1.0.0';

our %SARIF_LEVEL = (
    error      => 'error',
    warning    => 'warning',
    note       => 'note',
    recommendation => 'note',
);

sub format {
    my ($class, $format, $results, %opt) = @_;
    $format = 'text' unless defined $format;
    $class->apply_baseline($results, $opt{baseline}) if $opt{baseline};
    return $class->text($results, %opt)   if $format eq 'text';
    return $class->csv($results, %opt)    if $format eq 'csv';
    return $class->json($results, %opt)   if $format eq 'json';
    return $class->sarif($results, %opt)  if $format eq 'sarif';
    die "unknown output format '$format' (expected text, csv, json or sarif)\n";
}

# ---------------------------------------------------------------------------
# Cell helpers
# ---------------------------------------------------------------------------

sub _is_node {
    my ($cell) = @_;
    return ref $cell eq 'HASH' && defined $cell->{file};
}

sub cell_text {
    my ($cell) = @_;
    return '' unless defined $cell;
    if (_is_node($cell)) {
        return sprintf('%s:%s:%s', $cell->{file}, $cell->{line}, $cell->{col});
    }
    return $cell;
}

sub cell_plain {
    my ($cell) = @_;
    return '' unless defined $cell;
    return _is_node($cell) ? $cell->{text} : $cell;
}

# The message is the first string column after the location; node columns
# contribute their location, not their text (a result is "sink + source").
sub message_for {
    my ($row) = @_;
    my @strings;
    my @texts;
    for my $i (1 .. $#$row) {
        my $cell = $row->[$i];
        if (_is_node($cell)) {
            push @texts, $cell->{text};
        }
        elsif (defined $cell && length $cell) {
            push @strings, $cell;
        }
    }
    return $strings[0] if @strings;
    return $texts[-1] if @texts;
    return 'Result';
}

sub location_for {
    my ($row) = @_;
    for my $cell (@$row) {
        return $cell if _is_node($cell);
    }
    return undef;
}

# A fingerprint identifies a result across runs. It is built from the query
# id, file, message and the occurrence of that triple, never from a line or
# column, so edits above a finding do not make it look new. Occurrence keeps
# two otherwise identical findings distinct. The fingerprints stay parallel to
# the rows and are computed over the whole result set before baseline
# filtering, so removing one row cannot renumber the others.
sub attach_fingerprints {
    my ($class, $results) = @_;
    my %seen;

    for my $result (@$results) {
        next if defined $result->{fingerprints};
        my $id = $result->{meta}{id} // '';
        my @fingerprints;
        for my $row (@{ $result->{rows} || [] }) {
            my $loc = location_for($row);
            my $key = join("\0", $id,
                $loc ? ($loc->{file} // '') : '',
                message_for($row));
            push @fingerprints, md5_hex($key . "\0" . $seen{$key}++);
        }
        $result->{fingerprints} = \@fingerprints;
    }
    return;
}

# The place a finding occupies: query, file, line and column.  A baseline with
# a result there already knows the sink, even when the dataflow witness it
# reported has since changed (another source reaching the same sink), which
# leaves the fingerprint different though the finding is the same.
sub baseline_location_key {
    my ($class, $id, $loc) = @_;
    return undef unless defined $id && ref $loc eq 'HASH';
    return undef unless defined $loc->{file} && defined $loc->{line};
    return join("\0", $id, $loc->{file}, $loc->{line}, $loc->{col} // '');
}

# Drop the rows whose fingerprint is already present in the baseline, keeping
# the parallel dataflow paths aligned with the surviving rows.  A result is
# also matched by place, so a finding whose reported witness changed (same
# query, file, line and column) is not made new by the analysis improving.
sub apply_baseline {
    my ($class, $results, $baseline) = @_;
    $class->attach_fingerprints($results);

    # An older caller may pass the fingerprint set itself.
    my ($known_fingerprints, $known_locations) =
        ref $baseline eq 'HASH' && ref $baseline->{fingerprints} eq 'HASH'
        ? ($baseline->{fingerprints}, $baseline->{locations} || {})
        : ($baseline, {});

    for my $result (@$results) {
        my $rows         = $result->{rows} || [];
        my $fingerprints = $result->{fingerprints} || [];
        my $paths        = $result->{paths};
        my (@rows_kept, @fingerprints_kept, @paths_kept);

        for my $i (0 .. $#$rows) {
            my $fingerprint = $fingerprints->[$i];
            next if defined $fingerprint && $known_fingerprints->{$fingerprint};
            # The same sink reported through a different dataflow witness has
            # a different message at the same place.  A message the baseline
            # already has there is a duplicate left to the fingerprint and its
            # occurrence, which keeps two identical findings distinct.
            my $where = $class->baseline_location_key(
                $result->{meta}{id}, location_for($rows->[$i]));
            if (defined $where && ref $known_locations->{$where} eq 'HASH') {
                my $message = message_for($rows->[$i]);
                next if !$known_locations->{$where}{$message};
            }
            push @rows_kept, $rows->[$i];
            push @fingerprints_kept, $fingerprint;
            push @paths_kept, $paths->[$i] if $paths && defined $paths->[$i];
        }

        $result->{rows}         = \@rows_kept;
        $result->{fingerprints} = \@fingerprints_kept;
        $result->{paths}        = \@paths_kept if $paths;
    }
    return;
}

sub _cell_json {
    my ($cell) = @_;
    return undef unless defined $cell;
    return $cell unless _is_node($cell);
    return {
        file     => $cell->{file},
        line     => $cell->{line},
        col      => $cell->{col},
        endLine  => $cell->{end_line},
        endCol   => $cell->{end_col},
        text     => $cell->{text},
    };
}

# ---------------------------------------------------------------------------
# Text
# ---------------------------------------------------------------------------

# How many findings a query produced, or that it found nothing, so a query
# that ran clean never reads like a failure.
sub _finding_count {
    my ($count) = @_;
    return ' (no findings)' unless $count;
    return " ($count finding)" if $count == 1;
    return " ($count findings)";
}

# The query's own QLDoc description, so the output says what it looks for.
# Metric and table queries report counts, not findings, and say so.
sub _query_description {
    my ($meta, $is_problem) = @_;
    my $description = $meta->{description} // '';
    $description =~ s/\s+/ /g;
    $description =~ s/^ | $//g;
    return $description if $is_problem;
    return length $description ? 'Not a finding: ' . lcfirst($description) : 'Not a finding.';
}

sub text {
    my ($class, $results, %opt) = @_;
    my $out = '';
    my ($total, %files) = (0);
    my ($problem_queries, $queries_with_findings) = (0, 0);

    for my $result (@$results) {
        my $meta = $result->{meta};
        next if $opt{skip_empty} && !@{ $result->{rows} };
        my $kind = $meta->{kind} // 'problem';
        my $is_problem = ($kind eq 'problem' || $kind eq 'path-problem');
        my $rows = $result->{rows} || [];

        if ($is_problem) {
            $problem_queries++;
            $queries_with_findings++ if @$rows;
        }

        if ($opt{headers} // 1) {
            $out .= $is_problem
                ? sprintf("%s (%s) - %s%s\n", $meta->{id}, $meta->{severity},
                    $meta->{name}, _finding_count(scalar @$rows))
                : sprintf("%s - %s\n", $meta->{id}, $meta->{name});
            my $description = _query_description($meta, $is_problem);
            $out .= "  $description\n" if length $description;
        }

        if ($kind eq 'metric' or $kind eq 'table') {
            $out .= '  ' . join('  ', @{ $result->{labels} }) . "\n";
            for my $row (@{ $result->{rows} }) {
                my @cells = map { cell_text($_) } @$row;
                $out .= '  ' . join('  ', @cells) . "\n";
            }
            $out .= "\n";
            next;
        }

        for my $row (@$rows) {
            my $loc = location_for($row);
            my $msg = message_for($row);
            if ($loc) {
                $out .= sprintf("%s:%s:%s: %s: %s [%s]\n",
                    $loc->{file}, $loc->{line}, $loc->{col},
                    $meta->{severity}, $msg, $meta->{id});
                $files{ $loc->{file} } = 1;
            }
            else {
                $out .= sprintf("%s: %s [%s]\n", $meta->{severity}, $msg, $meta->{id});
            }
            $total++;
        }
        $out .= "\n" if ($opt{headers} // 1);
    }

    if ($opt{summary} // 1) {
        # A run with no findings stays short: the per-query headers already
        # say (no findings), so the counts and the severity legend add nothing.
        my $note = $total && $problem_queries
            ? sprintf(' %d of %d security queries reported findings.',
                $queries_with_findings, $problem_queries)
            : '';
        $out .= sprintf("Found %d result(s) in %d file(s) from %d query/queries.%s\n",
            $total, scalar(keys %files), scalar @$results, $note);
        if ($total) {
            $out .= "Severity is the confidence of the query that reported a finding:\n"
                 .  "error is a definite security defect, warning a lower-confidence or\n"
                 .  "heuristic result. Both are reported: --fail-on-findings exits\n"
                 .  "non-zero for either, and --min-severity error leaves warnings out.\n";
        }
    }
    return $out;
}

# ---------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------

sub csv {
    my ($class, $results, %opt) = @_;
    my $out = '';
    for my $result (@$results) {
        my $meta = $result->{meta};
        $out .= "# " . $meta->{id} . " - " . $meta->{name} . "\n"
            if $opt{headers} // 1;
        $out .= join(',', map { _csv_field($_) } @{ $result->{labels} }) . "\n";
        for my $row (@{ $result->{rows} }) {
            $out .= join(',', map { _csv_field(cell_text($_)) } @$row) . "\n";
        }
        $out .= "\n" if $opt{headers} // 1;
    }
    return $out;
}

sub _csv_field {
    my ($value) = @_;
    $value = '' unless defined $value;
    if ($value =~ /[",\n]/) {
        $value =~ s/"/""/g;
        return qq{"$value"};
    }
    return $value;
}

# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

sub json {
    my ($class, $results, %opt) = @_;
    my @queries;
    for my $result (@$results) {
        my $meta = $result->{meta};
        my $entry = {
            id          => $meta->{id},
            name        => $meta->{name},
            description => $meta->{description},
            kind        => $meta->{kind},
            severity    => $meta->{severity},
            precision   => $meta->{precision},
            tags        => $meta->{tags},
            columns     => $result->{labels},
            results     => [
                map {
                    my $row = $_;
                    [ map { _cell_json($_) } @$row ]
                } @{ $result->{rows} }
            ],
        };
        if (my $paths = $result->{paths}) {
            $entry->{paths} = [
                map {
                    my $steps = $_;
                    [ map {
                        {
                            file        => $_->{file},
                            line        => $_->{line},
                            col         => $_->{col},
                            step        => $_->{step},
                            description => $_->{description},
                        }
                    } @$steps ]
                } @$paths
            ];
        }
        push @queries, $entry;
    }
    my $payload = {
        tool    => { name => 'CodeQL4Perl', version => $CodeQL4Perl::VERSION },
        queries => \@queries,
    };
    my $json = JSON::PP->new->utf8->pretty->canonical;
    return $json->encode($payload) . "\n";
}

# ---------------------------------------------------------------------------
# SARIF 2.1.0
# ---------------------------------------------------------------------------

sub sarif {
    my ($class, $results, %opt) = @_;
    $class->attach_fingerprints($results);

    # One run holds every query's findings.  Code scanning rejects a file
    # whose runs share a tool and category, and a run is meant to be one
    # invocation of the analysis tool: the rules array lists each query and
    # each result's ruleIndex points at its query.
    my @rules;
    my @sarif_results;
    for my $result (@$results) {
        my $meta = $result->{meta};
        # Metric and table queries describe the database; they are not
        # findings and have no place in a SARIF log.
        my $kind = $meta->{kind} // 'problem';
        next unless $kind eq 'problem' or $kind eq 'path-problem';
        next if $opt{skip_empty} && !@{ $result->{rows} };

        my $level = $SARIF_LEVEL{ $meta->{severity} // 'warning' } // 'warning';
        my @tags = @{ $meta->{tags} || [] };
        my $security_severity = $meta->{'security-severity'}
            // ($level eq 'error' ? '8.0' : $level eq 'warning' ? '5.5' : '3.0');

        my $rule = {
            id                   => $meta->{id},
            name                 => _sarif_name($meta->{name}),
            shortDescription     => { text => $meta->{name} },
            fullDescription      => { text => $meta->{description} },
            help                 => {
                text     => "$meta->{name}\n\n$meta->{description}\n",
                markdown => "**$meta->{name}**\n\n$meta->{description}\n",
            },
            defaultConfiguration => { level => $level },
            properties           => {
                tags                => \@tags,
                precision           => $meta->{precision} // 'medium',
                'security-severity' => "$security_severity",
            },
            relationships        => [],
        };

        my $rule_index = scalar @rules;
        push @rules, $rule;

        my $paths = $result->{paths} || [];
        for my $index (0 .. $#{ $result->{rows} }) {
            my $row = $result->{rows}[$index];
            my $loc = location_for($row);
            my $message = message_for($row);
            my %entry = (
                ruleId  => $meta->{id},
                ruleIndex => $rule_index,
                level   => $level,
                message => { text => $message },
            );
            if ($loc) {
                $entry{locations} = [{ physicalLocation => _physical($loc) }];
            }

            # A path-problem result carries the dataflow from source to sink
            # as a code flow, the way CodeQL's path queries do.
            my $path = $paths->[$index] || [];
            if (@$path) {
                my @steps;
                for my $step (@$path) {
                    push @steps, {
                        location       => {
                            physicalLocation => _physical($step),
                            message => {
                                text => $step->{description}
                                    // $step->{text}
                                    // 'dataflow step',
                            },
                        },
                        nestingLevel   => 0,
                        executionOrder => scalar(@steps) + 1,
                        importance     => ($step->{step} eq 'source'
                            or $step->{step} eq 'sink') ? 'essential' : 'important',
                    };
                }
                $entry{codeFlows} = [{
                    threadFlows => [{ locations => \@steps }],
                }];
            }
            # Code scanning only tracks results by primaryLocationLineHash,
            # so the same line-independent fingerprint is published under that
            # name as well as our own key, which --baseline reads back.
            my $fingerprint = $result->{fingerprints}[$index];
            $entry{partialFingerprints} = {
                'codeql4perl/v1'          => $fingerprint,
                'primaryLocationLineHash' => "$fingerprint:1",
            };
            push @sarif_results, \%entry;
        }
    }

    my @runs = ({
        tool => {
            driver => {
                name           => 'CodeQL4Perl',
                version        => $CodeQL4Perl::VERSION,
                semanticVersion => $CodeQL4Perl::VERSION,
                informationUri => 'https://codeql.github.com/',
                rules          => \@rules,
            },
        },
        invocations => [{
            executionSuccessful => JSON::PP::true,
            toolExecutionNotifications => [],
        }],
        results       => \@sarif_results,
        columnKind    => 'unicodeCodePoints',
    });

    my $payload = {
        '$schema' => 'https://json.schemastore.org/sarif-2.1.0.json',
        version   => '2.1.0',
        runs      => \@runs,
    };
    my $json = JSON::PP->new->utf8->pretty->canonical;
    return $json->encode($payload) . "\n";
}

sub _physical {
    my ($cell) = @_;
    # Code scanning reads a plain relative URI as a path in the repository,
    # so no uriBaseId is emitted; a base of file:/// would leave the location
    # pointing outside the checkout instead of at t/edge_cases.t.
    return {
        artifactLocation => {
            uri => $cell->{file},
        },
        region => {
            startLine   => $cell->{line} // 1,
            startColumn => $cell->{col} // 1,
            endLine     => $cell->{end_line} // $cell->{line} // 1,
            endColumn   => $cell->{end_col} // $cell->{col} // 1,
        },
    };
}

sub _sarif_name {
    my ($name) = @_;
    $name = '' unless defined $name;
    $name =~ s/[^A-Za-z0-9]+/ /g;
    $name =~ s/^\s+|\s+$//g;
    return length $name ? $name : 'Query';
}

1;
