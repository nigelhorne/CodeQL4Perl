package CodeQL4Perl::Taint;

# Interprocedural taint analysis over the extracted facts.
#
# This is the part of CodeQL4Perl that answers "can untrusted input reach this
# dangerous operation?".  It works only from database facts:
#
#   taint_sources   nodes where input enters (param(), %ENV, @ARGV, <STDIN>)
#   taint_sinks     nodes where input is dangerous (system(), open(), eval(), ...)
#   assignments     variable <- expression, with the variables the expression
#                   references and the calls it makes
#   call_args       argument regions with the same information
#   returns         what each subroutine returns
#   params          how call sites bind arguments to parameters
#   sanitized_vars  variables a validation guard has checked
#
# Approach: a variable is tainted at a use site if the most recent assignment
# to it before that use (in the same subroutine) is tainted, or if it is a
# parameter bound to a tainted argument at some call site.  Expressions are
# tainted if they reference a tainted variable, call a source, or pass taint
# through a call.  A few fixed-point sweeps handle recursion and call graphs.
#
# Every flow also records the ordered steps it took (taint_steps): the source,
# each assignment, interpolation, call argument, parameter binding, return and
# finally the sink.  Queries expose them through TaintPathStep, and path-problem
# results render them as a SARIF code flow, like a CodeQL path query.
#
# The analysis is deliberately flow-insensitive between sweeps and
# intraprocedural in ordering: it is the same trade-off CodeQL makes with a
# context-insensitive taint configuration, and the README documents it.

use strict;
use warnings;

our $VERSION = '1.0.0';

# Functions that neutralise taint for our sinks.
our %SANITIZER = map { $_ => 1 } qw(
    quotemeta int abs looks_like_number basename uri_escape uri_escape_utf8
    encode_entities escapeHTML escape_html html_escape quote
);

our $MAX_DEPTH  = 10;
our $MAX_SWEEPS = 6;

sub new {
    my ($class, %arg) = @_;
    return bless { db => $arg{db} }, $class;
}

sub run {
    my ($self) = @_;

    $self->{db}->clear('taint_flows');
    $self->{db}->clear('taint_steps');
    $self->_load;
    $self->_resolve_calls;

    my %flows;
    for my $sweep (1 .. $MAX_SWEEPS) {
        $self->{memo} = {};
        $self->{vmemo} = {};
        $self->{pmemo} = {};
        my $added = 0;

        for my $sink (@{ $self->{sinks} }) {
            my ($tainted, $witness, $via, $path) = $self->_sink_tainted($sink);
            next unless $tainted;
            next unless defined $witness;
            # One result per source and call: two tainted arguments of the
            # same call (rename($tmp, $doc)) are one finding, not two.
            my $key = join("\0", $sink->{kind}, $sink->{call} // '', $witness);
            next if $flows{$key};
            $flows{$key} = {
                kind        => $sink->{kind},
                call        => $sink->{call},
                source_node => $witness,
                sink_node   => $sink->{node},
                via         => defined $via && length $via ? $via : 'user input',
                description => $sink->{description},
                path        => $path || [],
            };
            $added++;
        }
        last if $added == 0;
    }

    my $count = 0;
    for my $flow (sort {
        $a->{sink_node} <=> $b->{sink_node} || $a->{kind} cmp $b->{kind}
    } values %flows) {
        my $flow_id = $self->{db}->insert('taint_flows', {
            source      => $flow->{source_node},
            sink        => $flow->{sink_node},
            kind        => $flow->{kind},
            via         => $flow->{via},
            call        => $flow->{call},
            source_node => $flow->{source_node},
            sink_node   => $flow->{sink_node},
        });

        my $position = 0;
        for my $step ($self->_normalise_path($flow)) {
            $self->{db}->insert('taint_steps', {
                flow        => $flow_id,
                position    => $position++,
                node        => $step->{node},
                kind        => $step->{kind},
                description => $step->{description},
            });
        }
        $count++;
    }

    $self->{db}->set_metric('taintFlows', $count);
    return $count;
}

# ---------------------------------------------------------------------------
# Path steps
# ---------------------------------------------------------------------------

sub _step {
    my ($self, $node, $kind, $description) = @_;
    return { node => $node, kind => $kind, description => $description };
}

# Append a step unless it repeats the previous location.  Paths are capped so
# a pathological call graph cannot build an unbounded trail.
sub _append {
    my ($self, $path, $node, $kind, $description) = @_;
    return $path unless defined $node;
    return $path if @$path && defined $path->[-1]{node} && $path->[-1]{node} == $node;
    return $path if @$path >= 64;
    push @$path, $self->_step($node, $kind, $description);
    return $path;
}

# The expression that consumed the tainted value: an assignment target, a call
# argument or a return statement.
sub _append_owner {
    my ($self, $path, $kind, $owner) = @_;

    if ($kind eq 'assignment') {
        my $name = $self->{var_names}{ $owner->{var} } // 'a variable';
        $self->_append($path, $owner->{value} // $owner->{rhs_node},
            'assignment', "assigned to $name");
    }
    elsif ($kind eq 'arg') {
        my $call = $self->{calls}{ $owner->{call} };
        my $name = $call && defined $call->{name} ? $call->{name} : 'a call';
        my $pos  = defined $owner->{position} ? $owner->{position} + 1 : 'an';
        $self->_append($path, $owner->{node}, 'argument',
            "passed as argument $pos to $name()");
    }
    elsif ($kind eq 'return') {
        my $sub = $self->{subs}{ $owner->{sub} };
        my $name = $sub && defined $sub->{name} ? $sub->{name} : 'a subroutine';
        $self->_append($path, $owner->{node}, 'return', "returned from $name()");
    }
    return $path;
}

# The sink step is usually the argument that was already the last step of the
# expression path, so mark that step rather than repeating the location.
sub _mark_sink {
    my ($self, $path, $node, $description) = @_;
    if (@$path && defined $node && defined $path->[-1]{node}
        && $path->[-1]{node} == $node) {
        $path->[-1]{kind} = 'sink';
        $path->[-1]{description} = $description;
        return $path;
    }
    return $self->_append($path, $node, 'sink', $description);
}

# Guarantee the endpoints and drop consecutive duplicates: a flow always
# starts at the source node and ends at the sink node.
sub _normalise_path {
    my ($self, $flow) = @_;
    my @out;
    for my $step (@{ $flow->{path} || [] }) {
        next unless defined $step->{node};
        next if @out && $out[-1]{node} == $step->{node};
        push @out, $step;
    }
    if (!@out || $out[0]{node} != $flow->{source_node}) {
        unshift @out, $self->_step($flow->{source_node}, 'source',
            'user input enters here');
    }
    if ($out[-1]{node} != $flow->{sink_node}) {
        push @out, $self->_step($flow->{sink_node}, 'sink',
            $flow->{description} // 'reaches a dangerous operation');
    }
    elsif ($out[-1]{kind} ne 'sink') {
        $out[-1]{kind} = 'sink';
        $out[-1]{description} = $flow->{description}
            // $out[-1]{description} // 'reaches a dangerous operation';
    }
    return @out;
}

# ---------------------------------------------------------------------------
# Loading facts
# ---------------------------------------------------------------------------

sub _load {
    my ($self) = @_;
    my $db = $self->{db};

    for my $row (@{ $db->select_all('SELECT name, id FROM variables') }) {
        $self->{var_names}{ $row->{id} } = $row->{name};
    }

    $self->{calls} = {};
    for my $row (@{ $db->select_all(
        'SELECT id, name, node, sub, file, package, is_method, is_builtin,
                invocant, nargs, assignment, variable
         FROM calls') }) {
        $self->{calls}{ $row->{id} } = { %$row, args => {} };
    }

    # `package Foo; use Left qw(run)` makes an unqualified run() in package
    # Foo Left::run; another package in the same file importing run() from a
    # different module is a different name.
    for my $row (@{ $db->select_all(
        'SELECT file, package, module, name FROM imports') }) {
        next unless defined $row->{file};
        next unless defined $row->{name} && length $row->{name};
        next unless defined $row->{module} && length $row->{module};
        my $package = defined $row->{package} && length $row->{package}
            ? $row->{package} : 'main';
        $self->{imports_by_file}{ $row->{file} }{ $package }{ $row->{name} } =
            $row->{module} . '::' . $row->{name};
    }

    for my $row (@{ $db->select_all(
        'SELECT a.id, a.call, a.position, a.node, a.value, a.text, a.sanitized,
                a.source, a.nested_calls, c.sub AS sub
         FROM call_args a JOIN calls c ON c.id = a.call') }) {
        my $call = $self->{calls}{ $row->{call} } or next;
        $call->{args}{ $row->{position} } = $row;
        $self->{arg_by_id}{ $row->{id} } = $row;
    }

    for my $row (@{ $db->select_all(
        'SELECT id, var, line, sub, sanitized, source, nested_calls, value,
                statement, rhs_node
         FROM assignments') }) {
        push @{ $self->{assign_by_var}{ $row->{var} } }, $row;
        $self->{assignments}{ $row->{id} } = $row;
    }

    for my $row (@{ $db->select_all(
        'SELECT node, var FROM var_accesses WHERE node IS NOT NULL') }) {
        $self->{var_by_node}{ $row->{node} } = $row->{var};
    }

    for my $row (@{ $db->select_all(
        'SELECT owner_kind, owner_id, var, node, kind FROM expr_refs') }) {
        push @{ $self->{owner_refs}{ $row->{owner_kind} . ':' . $row->{owner_id} }
            }, { var => $row->{var}, node => $row->{node}, kind => $row->{kind} };
    }

    for my $row (@{ $db->select_all('SELECT node, kind, description, var FROM taint_sources') }) {
        $self->{source_node}{ $row->{node} } = $row;
        if (defined $row->{var}) {
            my $name = $self->{var_names}{ $row->{var} } // '';
            $name = '%ENV' if $name eq '$ENV';
            $name = '@ARGV' if $name eq '$ARGV';
            $self->{perm_tainted}{ $row->{var} } ||= {
                witness     => $row->{node},
                via         => $name,
                kind        => $row->{kind},
                description => $row->{description},
            };
        }
    }

    $self->{sinks} = $db->select_all(
        'SELECT id, node, kind, description, arg_index, call, line
         FROM taint_sinks ORDER BY id');

    for my $row (@{ $db->select_all('SELECT id, sub, sanitized, source, nested_calls
                                     FROM returns') }) {
        next unless defined $row->{sub};    # a return outside any subroutine
        push @{ $self->{returns_by_sub}{ $row->{sub} } }, $row;
        $self->{return_by_id}{ $row->{id} } = $row;
    }

    for my $row (@{ $db->select_all('SELECT sub, var, name, position, node FROM params') }) {
        my $vid = $row->{var};
        next unless defined $vid;
        $self->{param_pos}{ $row->{sub} . ':' . $vid } = $row->{position};
        $self->{param_name}{ $row->{sub} . ':' . $row->{position} } = $row->{name};
        $self->{param_node}{ $row->{sub} . ':' . $row->{position} } = $row->{node};
    }

    for my $row (@{ $db->select_all('SELECT var, line FROM sanitized_vars') }) {
        push @{ $self->{guarded}{ $row->{var} } }, $row->{line};
    }
    $self->{guarded}{$_} = [ sort { $a <=> $b } @{ $self->{guarded}{$_} } ]
        for keys %{ $self->{guarded} || {} };

    for my $row (@{ $db->select_all('SELECT id, name, package, is_method FROM subs') }) {
        $self->{subs}{ $row->{id} } = $row;
        $self->{sub_by_qname}{ (defined $row->{package} ? $row->{package} : 'main')
            . '::' . $row->{name} } = $row->{id}
            if defined $row->{name} && length $row->{name};
        push @{ $self->{sub_by_name}{ $row->{name} } }, $row->{id}
            if defined $row->{name} && length $row->{name};
    }

    # The class of an object, when it is visible from the assignment that made
    # it: `my $obj = Class->new(...)` or `my $obj = bless {...}, 'Class'`.
    for my $assignment (values %{ $self->{assignments} }) {
        my $class = $self->_assigned_class($assignment);
        next unless defined $class;
        push @{ $self->{classes_by_var}{ $assignment->{var} } }, {
            class => $class,
            line  => $assignment->{line} // 0,
            sub   => $assignment->{sub},
            id    => $assignment->{id},
        };
    }

    return 1;
}

# The class name an assignment gives its variable, if it uses one of the two
# simple construction forms.
sub _assigned_class {
    my ($self, $assignment) = @_;
    my $text = $self->{db}->node_text($assignment->{rhs_node});
    return $1 if $text =~ /^\s*([A-Za-z_]\w*(?:::\w+)*)\s*->\s*new\b/;

    return undef unless $text =~ /^\s*bless\b/;

    # bless is not always recorded as a call, so read its class argument from
    # the recorded call when available and from the expression text otherwise.
    for my $cid (split /,/, $assignment->{nested_calls} // '') {
        my $call = $self->{calls}{$cid} or next;
        next unless ($call->{name} // '') eq 'bless';
        my $arg = $call->{args}{1} or next;
        my $class = $self->_class_name($arg->{text}, $call->{package});
        return $class if defined $class;
    }
    if ($text =~ /,\s*([A-Za-z_]\w*(?:::\w+)*|'[^']*'|"[^"]*"|__PACKAGE__)\s*;?\s*$/) {
        my $package = $self->{subs}{ $assignment->{sub} }
            ? $self->{subs}{ $assignment->{sub} }{package} : undef;
        return $self->_class_name($1, $package);
    }
    return undef;
}

sub _class_name {
    my ($self, $text, $package) = @_;
    return undef unless defined $text;
    $text =~ s/^\s+|\s+$//g;
    return undef unless length $text;
    return $package // 'main' if $text eq '__PACKAGE__';
    return $2 if $text =~ /^(['"])([A-Za-z_]\w*(?:::\w+)*)\1$/;
    return $text if $text =~ /^[A-Za-z_]\w*(?:::\w+)*$/;
    return undef;
}

# The class of the object in a method call's invocant variable, using the most
# recent construction before the call in the same subroutine.
sub _class_of {
    my ($self, $vid, $call) = @_;
    my $list = $self->{classes_by_var}{$vid} or return undef;
    my @same = grep {
        defined $call->{sub} && defined $_->{sub} && $_->{sub} == $call->{sub}
            && $_->{line} <= ($call->{line} // 0)
    } @$list;
    my @pool = @same ? @same : @$list;
    my ($latest) = sort { $b->{line} <=> $a->{line} || $b->{id} <=> $a->{id} } @pool;
    return $latest ? $latest->{class} : undef;
}

sub _resolve_calls {
    my ($self) = @_;
    for my $cid (keys %{ $self->{calls} }) {
        my $call = $self->{calls}{$cid};
        my $sub = $self->_resolve_sub($call);
        next unless defined $sub;
        $call->{target} = $sub;
        push @{ $self->{call_sites}{$sub} }, $cid;
    }
    return 1;
}

sub _resolve_sub {
    my ($self, $call) = @_;
    my $name = $call->{name};
    return undef unless defined $name && length $name;

    # `$obj->method` where $obj was built as `Class->new` or `bless ..., Class`.
    # This comes before the builtin check: a method may share a name with a
    # builtin (write, select, open) and still be the class's own sub.
    if ($call->{is_method} && defined $call->{invocant}) {
        my $vid = $self->{var_by_node}{ $call->{invocant} };
        my $class = defined $vid ? $self->_class_of($vid, $call) : undef;
        if (defined $class) {
            my $q = $class . '::' . $name;
            return $self->{sub_by_qname}{$q} if exists $self->{sub_by_qname}{$q};
        }
    }

    return undef if $call->{is_builtin};

    if (defined $call->{namespace} && length $call->{namespace}) {
        my $q = $call->{namespace} . '::' . $name;
        return $self->{sub_by_qname}{$q} if exists $self->{sub_by_qname}{$q};
    }
    if (defined $call->{package} && length $call->{package}) {
        my $q = $call->{package} . '::' . $name;
        return $self->{sub_by_qname}{$q} if exists $self->{sub_by_qname}{$q};
    }

    my $file = $call->{file};
    if (!$call->{is_method} && defined $file) {
        # A name imported by `use Module qw(name)` into this package is that
        # module's sub, even when another module defines the same name.
        my $package = $call->{package} // 'main';
        my $imported = $self->{imports_by_file}{$file}
            && $self->{imports_by_file}{$file}{$package}
            ? $self->{imports_by_file}{$file}{$package}{$name} : undef;
        return $self->{sub_by_qname}{$imported}
            if defined $imported && exists $self->{sub_by_qname}{$imported};

        # Otherwise prefer the only definition in the calling file.
        my @here = grep {
            defined $self->{subs}{$_}{file} && $self->{subs}{$_}{file} == $file
        } @{ $self->{sub_by_name}{$name} || [] };
        return $here[0] if @here == 1;
    }

    my $list = $self->{sub_by_name}{$name};
    return $list->[0] if $list && @$list == 1;
    return undef;
}

# ---------------------------------------------------------------------------
# Taint queries
# ---------------------------------------------------------------------------

# Is this variable tainted at ($sub, $line)?
sub _var_tainted {
    my ($self, $vid, $sub, $line, $depth) = @_;
    $line = 0 unless defined $line;
    return (0) if $depth > $MAX_DEPTH;

    # A validation guard earlier in the file makes the variable safe.
    if (my $guards = $self->{guarded}{$vid}) {
        return (0) if grep { $_ <= $line } @$guards;
    }

    if (my $perm = $self->{perm_tainted}{$vid}) {
        my $path = [ $self->_step($perm->{witness}, 'source',
            $perm->{description} // "user input reaches $perm->{via}") ];
        return (1, $perm->{witness}, $perm->{via}, $path);
    }

    my $key = join(':', $vid, $sub // '', $line);
    return @{ $self->{vmemo}{$key} } if exists $self->{vmemo}{$key};
    $self->{vmemo}{$key} = [0];

    my $all = $self->{assign_by_var}{$vid} || [];

    # The most recent assignment before this use, in the same subroutine.
    my @same = grep {
        defined $sub && defined $_->{sub} && $_->{sub} == $sub
            && (defined $_->{line} ? $_->{line} <= $line : 0)
    } @$all;
    if (@same) {
        my ($latest) = sort {
            ($b->{line} // 0) <=> ($a->{line} // 0) || $b->{id} <=> $a->{id}
        } @same;
        my @res = $self->_owner('assignment', $latest->{id}, $depth + 1);
        $self->{vmemo}{$key} = \@res;
        return @res;
    }

    # A parameter of this subroutine.
    if (defined $sub && exists $self->{param_pos}{ $sub . ':' . $vid }) {
        my $pos = $self->{param_pos}{ $sub . ':' . $vid };
        my @res = $self->_param_tainted($sub, $pos, $depth + 1);
        if ($res[0]) {
            $self->{vmemo}{$key} = \@res;
            return @res;
        }
    }

    # Any assignment anywhere (package variables, other subroutines).
    my @before = grep { (defined $_->{line} ? $_->{line} : 0) <= $line } @$all;
    my @pool = @before ? @before : @$all;
    for my $a (sort {
        ($b->{line} // 0) <=> ($a->{line} // 0) || $b->{id} <=> $a->{id}
    } @pool) {
        my @res = $self->_owner('assignment', $a->{id}, $depth + 1);
        if ($res[0]) {
            $self->{vmemo}{$key} = \@res;
            return @res;
        }
    }

    $self->{vmemo}{$key} = [0];
    return (0);
}

# Is parameter $pos of $sub bound to tainted data at any call site?
sub _param_tainted {
    my ($self, $sub, $pos, $depth) = @_;
    return (0) if $depth > $MAX_DEPTH;

    my $is_method = $self->{subs}{$sub}{is_method} ? 1 : 0;
    return (0) if $is_method && $pos == 0;    # $self is not user input

    my $key = "$sub:$pos";
    return @{ $self->{pmemo}{$key} } if exists $self->{pmemo}{$key};
    $self->{pmemo}{$key} = [0];

    my $arg_pos = $pos - ($is_method ? 1 : 0);
    return (0) if $arg_pos < 0;

    for my $cid (@{ $self->{call_sites}{$sub} || [] }) {
        my $call = $self->{calls}{$cid};
        my $arg = $call->{args}{$arg_pos} or next;
        my @res = $self->_owner('arg', $arg->{id}, $depth + 1);
        if ($res[0]) {
            $res[2] //= $self->{param_name}{ $sub . ':' . $pos };
            my @path = @{ $res[3] || [] };
            my $name = $self->{param_name}{ $sub . ':' . $pos } // 'a parameter';
            my $sname = $self->{subs}{$sub} && defined $self->{subs}{$sub}{name}
                ? $self->{subs}{$sub}{name} : 'a subroutine';
            $self->_append(\@path, $self->{param_node}{ $sub . ':' . $pos },
                'parameter', "bound to parameter $name of $sname()");
            $res[3] = \@path;
            $self->{pmemo}{$key} = \@res;
            return @res;
        }
    }
    return (0);
}

# Evaluate one expression region: assignment RHS, call argument or return.
sub _owner {
    my ($self, $kind, $id, $depth) = @_;
    return (0) if $depth > $MAX_DEPTH;

    my $key = "$kind:$id";
    return @{ $self->{memo}{$key} } if exists $self->{memo}{$key};
    $self->{memo}{$key} = [0];

    my $owner =
          $kind eq 'assignment' ? $self->{assignments}{$id}
        : $kind eq 'arg'        ? $self->{arg_by_id}{$id}
        : $kind eq 'return'     ? $self->{return_by_id}{$id}
        :                         undef;

    return (0) unless $owner;

    if ($owner->{sanitized}) {
        $self->{memo}{$key} = [0];
        return (0);
    }

    # A direct source annotation on the expression itself.
    if ($owner->{source}) {
        my $witness = $owner->{node} // $owner->{value};
        my $path = [ $self->_step($witness, 'source', $owner->{source}) ];
        $self->{memo}{$key} =
            [ 1, $witness, $self->{var_names}{ $owner->{var} }, $path ];
        return @{ $self->{memo}{$key} };
    }

    my $line = $owner->{line};
    $line = $self->{db}->node_line($owner->{node}) unless defined $line;
    $line = 0 unless defined $line;

    for my $ref (@{ $self->{owner_refs}{$key} || [] }) {
        my $vid = $ref->{var};
        my ($tainted, $witness, $via, $path) =
            $self->_var_tainted($vid, $owner->{sub}, $line, $depth + 1);
        next unless $tainted;

        my @path = @{ $path || [] };
        if (($ref->{kind} // '') eq 'interpolation' && defined $ref->{node}) {
            my $name = $self->{var_names}{$vid} // 'a value';
            $self->_append(\@path, $ref->{node}, 'interpolation',
                "$name is interpolated into a string");
        }
        $self->_append_owner(\@path, $kind, $owner);

        $via //= $self->{var_names}{$vid};
        $self->{memo}{$key} = [ 1, $witness, $via, \@path ];
        return @{ $self->{memo}{$key} };
    }

    for my $cid (split /,/, ($owner->{nested_calls} // '')) {
        next unless length $cid;
        my ($tainted, $witness, $via, $path) = $self->_call_tainted($cid, $depth + 1);
        if ($tainted) {
            my @path = @{ $path || [] };
            $self->_append_owner(\@path, $kind, $owner);
            $via //= $self->{var_names}{ $owner->{var} };
            $self->{memo}{$key} = [ 1, $witness, $via, \@path ];
            return @{ $self->{memo}{$key} };
        }
    }

    return (0);
}

# Does a call return tainted data?
sub _call_tainted {
    my ($self, $cid, $depth) = @_;
    return (0) if $depth > $MAX_DEPTH;

    my $key = "call:$cid";
    return @{ $self->{memo}{$key} } if exists $self->{memo}{$key};
    $self->{memo}{$key} = [0];

    my $call = $self->{calls}{$cid} or return (0);

    if (my $src = $self->{source_node}{ $call->{node} }) {
        my $path = [ $self->_step($call->{node}, 'source', $src->{description}) ];
        $self->{memo}{$key} = [ 1, $call->{node}, $src->{description}, $path ];
        return @{ $self->{memo}{$key} };
    }

    return (0) if $SANITIZER{ $call->{name} };

    # A user subroutine: taint comes back through its return statements.
    if (defined $call->{target}) {
        my $returns = $self->{returns_by_sub}{ $call->{target} } || [];
        if (@$returns) {
            for my $ret (@$returns) {
                my @res = $self->_owner('return', $ret->{id}, $depth + 1);
                if ($res[0]) {
                    my @path = @{ $res[3] || [] };
                    my $name = defined $call->{name} ? $call->{name} : 'a call';
                    $self->_append(\@path, $call->{node}, 'call',
                        "$name() returns the tainted value");
                    $res[3] = \@path;
                    $self->{memo}{$key} = \@res;
                    return @res;
                }
            }
            return (0);
        }
    }

    # Otherwise the call passes its arguments through.
    for my $pos (sort { $a <=> $b } keys %{ $call->{args} }) {
        my @res = $self->_owner('arg', $call->{args}{$pos}{id}, $depth + 1);
        if ($res[0]) {
            my @path = @{ $res[3] || [] };
            my $name = defined $call->{name} ? $call->{name} : 'a call';
            $self->_append(\@path, $call->{node}, 'call',
                "$name() passes the value through");
            $res[3] = \@path;
            $self->{memo}{$key} = \@res;
            return @res;
        }
    }

    return (0);
}

# Is the argument at a sink tainted?
sub _sink_tainted {
    my ($self, $sink) = @_;
    my $call = $self->{calls}{ $sink->{call} } or return (0);

    my @res;
    my $pos = $sink->{arg_index};
    if (defined $pos && $call->{args}{$pos}) {
        @res = $self->_owner('arg', $call->{args}{$pos}{id}, 0);
    }
    else {
        # A sink recorded on the call itself (for example a bare qx or qr).
        for my $p (sort { $a <=> $b } keys %{ $call->{args} }) {
            my @maybe = $self->_owner('arg', $call->{args}{$p}{id}, 0);
            if ($maybe[0]) { @res = @maybe; last; }
        }
    }
    return (0) unless @res && $res[0];

    my @path = @{ $res[3] || [] };
    my $node = $sink->{node} // $call->{node};
    $self->_mark_sink(\@path, $node,
        $sink->{description} // 'reaches a dangerous operation');
    return ($res[0], $res[1], $res[2], \@path);
}

1;
