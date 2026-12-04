package CodeQL4Perl::Engine;

# Evaluates compiled queries against a database and turns rows of node ids
# into rows of source locations.

use strict;
use warnings;

use File::Spec;

use CodeQL4Perl::QL;
use CodeQL4Perl::Schema;

our $VERSION = '1.0.0';

sub new {
    my ($class, %arg) = @_;
    return bless { db => $arg{db} }, $class;
}

sub db { $_[0]->{db} }

# Parse a list of query files.
sub load_queries {
    my ($self, @files) = @_;
    my @queries;
    for my $file (@files) {
        my $query = CodeQL4Perl::QL->parse_file($file);
        push @queries, $query;
    }
    return \@queries;
}

sub run_queries {
    my ($self, $queries) = @_;
    my @results;
    for my $query (@$queries) {
        push @results, $self->run_query($query);
    }
    return \@results;
}

sub run_query {
    my ($self, $query) = @_;
    my $db = $self->{db};
    my $dbh = $db->dbh;

    my $compiled = CodeQL4Perl::QL->compile($query, $dbh);

    my $sth = $dbh->prepare($compiled->{sql});
    $sth->execute(@{ $compiled->{bind} });

    my @rows;
    my @paths;
    my %cache;
    my $wants_path = (($query->{meta}{kind} // '') eq 'path-problem');
    while (my $row = $sth->fetchrow_arrayref) {
        my @out;
        for my $i (0 .. $#{ $compiled->{columns} }) {
            my $type = $compiled->{columns}[$i];
            my $value = $row->[$i];
            if ($type eq 'node' && defined $value) {
                $out[$i] = $self->_node_info($value, \%cache);
            }
            else {
                $out[$i] = $value;
            }
        }
        push @rows, \@out;
        push @paths, $wants_path ? $self->_path_for(\@out, \%cache) : [];
    }
    $sth->finish;

    my @order = sort {
        my ($af, $al, $ac) = _sort_key($rows[$a]);
        my ($bf, $bl, $bc) = _sort_key($rows[$b]);
        $af cmp $bf || $al <=> $bl || $ac <=> $bc
    } 0 .. $#rows;
    @rows = map { $rows[$_] } @order;
    @paths = map { $paths[$_] } @order if $wants_path;

    return {
        query    => $query,
        meta     => $query->{meta},
        compiled => $compiled,
        columns  => $compiled->{columns},
        labels   => $compiled->{labels},
        rows     => \@rows,
        ($wants_path ? (paths => \@paths) : ()),
    };
}

# The recorded steps of the flow behind a path-problem result: the query
# selects (location, source, sink, message), so the source and sink node ids
# identify the flow.
sub _path_for {
    my ($self, $row, $cache) = @_;
    my ($source, $sink) = ($row->[1], $row->[2]);
    return [] unless ref $source eq 'HASH' && ref $sink eq 'HASH'
        && defined $source->{id} && defined $sink->{id};

    my $key = $source->{id} . ':' . $sink->{id};
    return $self->{path_cache}{$key} if exists $self->{path_cache}{$key};

    my $flow = $self->{db}->select_row(
        'SELECT id FROM taint_flows WHERE source_node = ? AND sink_node = ?
         ORDER BY id LIMIT 1', $source->{id}, $sink->{id});

    my @steps;
    if ($flow) {
        my $rows = $self->{db}->select_all(
            'SELECT node, kind, description FROM taint_steps
             WHERE flow = ? ORDER BY position', $flow->{id});
        for my $step (@$rows) {
            my $info = $self->_node_info($step->{node}, $cache);
            next unless $info;
            push @steps, {
                %$info,
                step        => $step->{kind},
                description => $step->{description},
            };
        }
    }
    return $self->{path_cache}{$key} = \@steps;
}

sub _sort_key {
    my ($row) = @_;
    for my $cell (@$row) {
        next unless ref $cell eq 'HASH' && defined $cell->{file};
        return ($cell->{file}, $cell->{line} // 0, $cell->{col} // 0);
    }
    return ('', 0, 0);
}

sub _node_info {
    my ($self, $id, $cache) = @_;
    return undef unless defined $id;
    return $cache->{$id} if exists $cache->{$id};
    my $row = $self->{db}->node_location($id);
    unless ($row) {
        return $cache->{$id} = undef;
    }
    my $text = defined $row->{value} && length $row->{value}
        ? $row->{value}
        : (defined $row->{name} && length $row->{name} ? $row->{name} : $row->{kind});
    return $cache->{$id} = {
        id       => $row->{id},
        kind     => $row->{kind},
        file     => $row->{file} // '<unknown>',
        line     => $row->{line} // 1,
        col      => $row->{col} // 1,
        end_line => $row->{end_line} // $row->{line} // 1,
        end_col  => $row->{end_col} // $row->{col} // 1,
        text     => defined $text ? $text : '',
    };
}

# Resolve a --query argument: a path, or a query id from a pack.
sub resolve_query {
    my ($self, $spec, $pack_dirs) = @_;

    return $spec if -f $spec;

    for my $dir (@$pack_dirs) {
        my $candidate = File::Spec->catfile($dir, "$spec.ql");
        return $candidate if -f $candidate;
        opendir my $dh, $dir or next;
        for my $file (readdir $dh) {
            next unless $file =~ /\.ql$/;
            my $path = File::Spec->catfile($dir, $file);
            my $id = _query_id($path);
            if (defined $id && $id eq $spec) {
                closedir $dh;
                return $path;
            }
        }
        closedir $dh;
    }
    return undef;
}

sub _query_id {
    my ($path) = @_;
    open my $fh, '<', $path or return undef;
    my $text;
    {
        local $/;
        $text = <$fh>;
    }
    close $fh;
    return $1 if $text =~ /^\s*\*\s*\@id\s+(\S+)/m;
    return undef;
}

# Every .ql file in a pack directory, in a stable order.
sub pack_queries {
    my ($self, @dirs) = @_;
    my @files;
    for my $dir (@dirs) {
        next unless -d $dir;
        opendir my $dh, $dir or next;
        push @files, map { File::Spec->catfile($dir, $_) }
            grep { /\.ql$/ } sort readdir $dh;
        closedir $dh;
    }
    return \@files;
}

1;
