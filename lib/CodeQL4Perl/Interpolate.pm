package CodeQL4Perl::Interpolate;

# Scanner for Perl string/backtick/heredoc/regex interpolation.
#
# PPI tokenises an interpolating literal as a single opaque token, so the
# extractor needs its own scanner to recover the variables a literal
# interpolates.  Given the raw literal body it returns the variables with the
# subscript chain that follows each one ("$h{k}" -> $h handle "{k}"), which is
# what taint tracking and the interpolation relation need.

use strict;
use warnings;

our $VERSION = '1.0.0';

# Perl's punctuation variables, i.e. the ones that are a sigil plus one
# non-word character.
our %SPECIAL = map { $_ => 1 } split //, q{_&`'+!@/\,;.:?^|~=-%"[]<>()*0123456789};

sub scan {
    my ($text, %opt) = @_;
    return [] unless defined $text;

    my $start_line = $opt{line} // 1;
    my $start_col  = $opt{col}  // 1;
    my $n          = length $text;

    my @parts;
    my $i = 0;

    while (1) {
        # The scanner is the hot path for every literal in a file, so it must
        # always make progress: an undefined or non-advancing cursor would
        # spin forever on real code.
        last unless defined $i && $i < $n;
        my $ch = substr($text, $i, 1);

        # Backslash escapes the next character, and \Q ... \E quotes a run.
        if ($ch eq '\\') {
            if (substr($text, $i + 1, 1) eq 'Q') {
                my $end = index($text, '\\E', $i + 2);
                $i = $end < 0 ? $n : $end + 2;
                next;
            }
            $i += 2;
            next;
        }

        unless ($ch eq '$' or $ch eq '@') {
            $i++;
            next;
        }

        my $sigil = $ch;
        my $j = $i + 1;
        if ($j >= $n) { last }

        my $next = substr($text, $j, 1);

        # ${name}, ${ expression }, @{name}
        if ($next eq '{') {
            my ($inner, $end) = _balanced($text, $j);
            unless (defined $inner) { $i++; next }
            my $whole = substr($text, $i, $end - $i);
            if ($inner =~ /^\s*([\$\@])\s*([A-Za-z_]\w*(?:::\w+)*)\s*$/) {
                my ($sig, $name) = ($1, $2);
                push @parts, _part('var', $whole, $i, $start_line, $start_col, $text,
                    name => "$sig$name", sigil => $sig, handle => '');
            }
            elsif ($inner =~ /^\s*([A-Za-z_]\w*(?:::\w+)*)\s*$/) {
                # ${name} is the variable $name.
                push @parts, _part('var', $whole, $i, $start_line, $start_col, $text,
                    name => "$sigil$1", sigil => $sigil, handle => '');
            }
            elsif ($inner =~ /^\s*\\/) {
                # ${ \ expr } - a scalar reference containing an expression.
                push @parts, _part('expr', $whole, $i, $start_line, $start_col, $text);
                push @parts, _scan_inner($inner, $start_line, $start_col, $text, $i + 2);
            }
            else {
                # ${name} written with an expression inside, e.g. ${ $_ }.
                push @parts, _part('expr', $whole, $i, $start_line, $start_col, $text);
                push @parts, _scan_inner($inner, $start_line, $start_col, $text, $i + 2);
            }
            $i = $end;
            next;
        }

        # $$ref, @$ref, $${name}
        if ($next eq '$' or $next eq '@') {
            my ($var, $end) = _var_after_sigil($text, $j);
            push @parts, _part('expr', substr($text, $i, $end - $i), $i, $start_line, $start_col, $text);
            if (defined $var) {
                push @parts, _part('var', substr($text, $j, $end - $j), $i + 1, $start_line, $start_col, $text,
                    name => $var, sigil => substr($var, 0, 1), handle => '');
            }
            $i = $end;
            next;
        }

        # $#array is the last index, not the array itself.  `$#$ref` and a
        # bare trailing `$#` have no name to read, so only the sigil pair is
        # consumed.
        if ($next eq '#') {
            my ($name, $end) = _name_at($text, $j + 1);
            $end = $j + 1 unless defined $end && $end > $i;
            push @parts, _part('expr', substr($text, $i, $end - $i), $i, $start_line, $start_col, $text);
            $i = $end;
            next;
        }

        # $name, @name, $Foo::bar
        my ($name, $end) = _name_at($text, $j);
        if (defined $name) {
            my $var = "$sigil$name";
            my ($handle, $end2) = _subscripts($text, $end);
            push @parts, _part('var', substr($text, $i, $end2 - $i), $i, $start_line, $start_col, $text,
                name => $var, sigil => $sigil, handle => $handle);
            # Nested variables inside subscripts: $h{ $key }
            if ($handle =~ /[\$\@]/) {
                my $inner_start = $end;
                push @parts, _scan_inner(substr($text, $inner_start, $end2 - $inner_start),
                    $start_line, $start_col, $text, $inner_start);
            }
            $i = $end2;
            next;
        }

        # Punctuation variables: $_, $!, $1, $/ ...
        if ($SPECIAL{$next}) {
            my $var = "$sigil$next";
            my $end2 = $j + 1;
            # $^W style variables.
            push @parts, _part('var', $var, $i, $start_line, $start_col, $text,
                name => $var, sigil => $sigil, handle => '');
            $i = $end2;
            next;
        }

        $i++;
    }

    return \@parts;
}

sub _scan_inner {
    my ($inner, $start_line, $start_col, $outer, $outer_offset) = @_;
    my ($l, $c) = _pos($outer, $outer_offset, $start_line, $start_col);
    return @{ scan($inner, line => $l, col => $c + 1) };
}

sub _part {
    my ($type, $text, $offset, $start_line, $start_col, $whole, %extra) = @_;
    my ($line, $col) = _pos($whole, $offset, $start_line, $start_col);
    return {
        type   => $type,
        text   => $text,
        offset => $offset,
        line   => $line,
        col    => $col,
        %extra,
    };
}

# Line and column of byte offset $k in $text, where $text starts at
# ($start_line, $start_col).
sub _pos {
    my ($text, $k, $start_line, $start_col) = @_;
    $k = length $text if $k > length $text;
    my $before = substr($text, 0, $k);
    my $nl = ($before =~ tr/\n//);
    if ($nl) {
        my $last = rindex($before, "\n");
        return ($start_line + $nl, $k - $last);
    }
    return ($start_line, $start_col + $k);
}

# Read a balanced delimited run starting at $open_index (which holds '{').
# Returns (inner_text, index_after_closing_delimiter).
sub _balanced {
    my ($text, $open) = @_;
    my %pairs = ('{' => '}', '(' => ')', '[' => ']', '<' => '>');
    my $o = substr($text, $open, 1);
    my $c = $pairs{$o} or return ();
    my $depth = 0;
    for (my $i = $open; $i < length $text; $i++) {
        my $ch = substr($text, $i, 1);
        if ($ch eq $o) { $depth++ }
        elsif ($ch eq $c) {
            $depth--;
            return (substr($text, $open + 1, $i - $open - 1), $i + 1) if $depth == 0;
        }
    }
    return ();
}

# A package-qualified identifier starting at $at.
sub _name_at {
    my ($text, $at) = @_;
    my $rest = substr($text, $at);
    return () unless $rest =~ /^((?:::)?[A-Za-z_]\w*(?:::\w+)*)/;
    my $name = $1;
    return ($name, $at + length $name);
}

# The variable following a sigil at $at (for $$ref and @$ref).
sub _var_after_sigil {
    my ($text, $at) = @_;
    my $sig = substr($text, $at, 1);
    return (undef, $at + 1) unless $sig eq '$' or $sig eq '@';
    my ($name, $end) = _name_at($text, $at + 1);
    return (undef, $at + 1) unless defined $name;
    return ("$sig$name", $end);
}

# Consume the subscript chain ("{k}", "[0]", "->{k}", "->[0]") at $at.
sub _subscripts {
    my ($text, $at) = @_;
    my $handle = '';
    my $i = $at;
    while ($i < length $text) {
        my $ch = substr($text, $i, 1);
        if ($ch eq '-' && substr($text, $i + 1, 1) eq '>') {
            my $n = substr($text, $i + 2, 1);
            if ($n eq '{' or $n eq '[') {
                my ($inner, $end) = _balanced($text, $i + 2);
                last unless defined $inner;
                $handle .= '->' . substr($text, $i + 2, $end - $i - 2);
                $i = $end;
                next;
            }
            last;
        }
        if ($ch eq '{' or $ch eq '[') {
            my ($inner, $end) = _balanced($text, $i);
            last unless defined $inner;
            $handle .= substr($text, $i, $end - $i);
            $i = $end;
            next;
        }
        last;
    }
    $handle =~ s/\s+/ /g;
    $handle = substr($handle, 0, 80) . '...' if length $handle > 80;
    return ($handle, $i);
}

1;
