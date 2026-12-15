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

use CodeQL4Perl::Extractor ();

# Functions that neutralise taint for particular sink kinds.  This is the
# extractor's table (name => [kinds protected]), shared so the two cannot drift
# apart.
our %SANITIZER;
*SANITIZER = \%CodeQL4Perl::Extractor::SANITIZER;

# Interprocedural hops followed before a flow is given up.  A hop is a call
# into a callee (its return statements) or out to a caller (its arguments), not
# every evaluation step: reading a variable's own assignment, or a call's own
# argument expression, costs nothing, so a straight chain of calls is followed
# for $MAX_HOPS hand-offs rather than about half that.
our $MAX_HOPS   = 10;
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
        # What a sanitiser clears depends on the sink, so results are
        # memoised per sink kind.
        $self->{memos} = {};
        my $added = 0;

        for my $sink (@{ $self->{sinks} }) {
            my $memos = $self->{memos}{ $sink->{kind} } ||=
                { memo => {}, vmemo => {}, pmemo => {} };
            @$self{qw(memo vmemo pmemo)} = @$memos{qw(memo vmemo pmemo)};
            $self->{sink_kind} = $sink->{kind};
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

    for my $row (@{ $db->rows('files', [qw(id path)]) }) {
        $self->{file_path}{ $row->{id} } = $row->{path};
    }

    for my $row (@{ $db->rows('variables', [qw(name id)]) }) {
        $self->{var_names}{ $row->{id} } = $row->{name};
    }

    $self->{calls} = {};
    for my $row (@{ $db->rows('calls', [qw(
        id name node sub file package namespace is_method
        is_builtin invocant nargs assignment variable line col)]) }) {
        $self->{calls}{ $row->{id} } = { %$row, args => {} };
    }

    # `package Foo; use Left qw(run)` makes an unqualified run() in package
    # Foo Left::run; another package in the same file importing run() from a
    # different module is a different name.
    for my $row (@{ $db->rows('imports', [qw(file package module name)]) }) {
        next unless defined $row->{file};
        next unless defined $row->{name} && length $row->{name};
        next unless defined $row->{module} && length $row->{module};
        my $package = defined $row->{package} && length $row->{package}
            ? $row->{package} : 'main';
        $self->{imports_by_file}{ $row->{file} }{ $package }{ $row->{name} } =
            $row->{module} . '::' . $row->{name};
    }

    for my $row (@{ $db->call_args_with_sub }) {
        my $call = $self->{calls}{ $row->{call} } or next;
        $call->{args}{ $row->{position} } = $row;
        $self->{arg_by_id}{ $row->{id} } = $row;
    }

    for my $row (@{ $db->rows('assignments', [qw(
        id var line sub sanitized sanitizes source nested_calls value
        statement rhs_node lhs_handle)]) }) {
        push @{ $self->{assign_by_var}{ $row->{var} } }, $row;
        $self->{assignments}{ $row->{id} } = $row;
    }

    for my $row (@{ $db->rows('var_accesses', [qw(node var handle)],
        where_not_null => ['node']) }) {
        $self->{var_by_node}{ $row->{node} } = $row->{var};
        $self->{read_handle}{ $row->{node} } = $row->{handle}
            if defined $row->{handle} && length $row->{handle};
    }

    for my $row (@{ $db->rows('expr_refs', [qw(owner_kind owner_id var node kind)]) }) {
        push @{ $self->{owner_refs}{ $row->{owner_kind} . ':' . $row->{owner_id} }
            }, { var => $row->{var}, node => $row->{node}, kind => $row->{kind} };
    }

    for my $row (@{ $db->rows('taint_sources', [qw(node kind description var)]) }) {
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

    $self->{sinks} = $db->rows('taint_sinks',
        [qw(id node kind description arg_index call line)], order => 'id');

    for my $row (@{ $db->rows('returns',
        [qw(id sub node sanitized sanitizes source nested_calls)]) }) {
        next unless defined $row->{sub};    # a return outside any subroutine
        push @{ $self->{returns_by_sub}{ $row->{sub} } }, $row;
        $self->{return_by_id}{ $row->{id} } = $row;
    }

    for my $row (@{ $db->rows('params', [qw(sub var name position node)]) }) {
        my $vid = $row->{var};
        next unless defined $vid;
        $self->{param_pos}{ $row->{sub} . ':' . $vid } = $row->{position};
        $self->{param_name}{ $row->{sub} . ':' . $row->{position} } = $row->{name};
        $self->{param_node}{ $row->{sub} . ':' . $row->{position} } = $row->{node};
    }

    for my $row (@{ $db->rows('sanitized_vars', [qw(var line)]) }) {
        push @{ $self->{guarded}{ $row->{var} } }, $row->{line};
    }
    $self->{guarded}{$_} = [ sort { $a <=> $b } @{ $self->{guarded}{$_} } ]
        for keys %{ $self->{guarded} || {} };

    for my $row (@{ $db->rows('subs', [qw(id name package is_method)]) }) {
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

# The class name an expression constructs, if it uses one of the two simple
# forms: `Class->new(...)` or `bless {...}, 'Class'`.
sub _expression_class {
    my ($self, $text, $nested_calls, $package) = @_;
    return undef unless defined $text;
    return $1 if $text =~ /^\s*([A-Za-z_]\w*(?:::\w+)*)\s*->\s*new\b/;

    return undef unless $text =~ /^\s*bless\b/;

    # bless is not always recorded as a call, so read its class argument from
    # the recorded call when available and from the expression text otherwise.
    for my $cid (split /,/, $nested_calls // '') {
        my $call = $self->{calls}{$cid} or next;
        next unless ($call->{name} // '') eq 'bless';
        my $arg = $call->{args}{1} or next;
        my $class = $self->_class_name($arg->{text}, $call->{package});
        return $class if defined $class;
    }
    if ($text =~ /,\s*([A-Za-z_]\w*(?:::\w+)*|'[^']*'|"[^"]*"|__PACKAGE__)\s*;?\s*$/) {
        return $self->_class_name($1, $package);
    }
    return undef;
}

# The class name an assignment gives its variable.
sub _assigned_class {
    my ($self, $assignment) = @_;
    my $package = $assignment->{sub} && $self->{subs}{ $assignment->{sub} }
        ? $self->{subs}{ $assignment->{sub} }{package} : undef;
    return $self->_expression_class(
        $self->{db}->node_text($assignment->{rhs_node}),
        $assignment->{nested_calls}, $package);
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

# Every class the object held by a variable may have at ($sub, $line), in a
# deterministic order: the most recent construction assigned to it, or - when
# the variable is a parameter - the classes of the arguments at its call
# sites, ordered by source position.
sub _var_classes {
    my ($self, $vid, $sub, $line, $depth) = @_;
    return [] unless defined $vid;
    return [] if $depth > $MAX_HOPS;
    $line = 0 unless defined $line;

    my $key = join(':', $vid, $sub // '', $line);
    my $memo = $self->{class_memo}{$key};
    return $memo if defined $memo;
    $self->{class_memo}{$key} = [];    # recursion guard

    my @classes;
    if (my $list = $self->{classes_by_var}{$vid}) {
        my @same = grep {
            defined $sub && defined $_->{sub} && $_->{sub} == $sub
                && $_->{line} <= $line
        } @$list;
        my @pool = @same ? @same : @$list;
        my ($latest) = sort {
            $b->{line} <=> $a->{line} || $b->{id} <=> $a->{id}
        } @pool;
        push @classes, $latest->{class} if $latest;
    }

    if (!@classes && defined $sub) {
        my $pos = $self->{param_pos}{ $sub . ':' . $vid };
        @classes = @{ $self->_param_classes($sub, $pos, $depth + 1) }
            if defined $pos;
    }

    $self->{class_memo}{$key} = \@classes;
    return \@classes;
}

# The classes a parameter receives, deduplicated and ordered by call-site
# source position, so the choice does not depend on hash iteration order.
sub _param_classes {
    my ($self, $sub, $pos, $depth) = @_;
    return [] if $depth > $MAX_HOPS;

    my $is_method = $self->{subs}{$sub}{is_method} ? 1 : 0;
    return [] if $is_method && $pos == 0;    # $self is the receiver
    my $arg_pos = $pos - ($is_method ? 1 : 0);
    return [] if $arg_pos < 0;

    my $key = "$sub:$pos";
    my $memo = $self->{class_param_memo}{$key};
    return $memo if defined $memo;
    $self->{class_param_memo}{$key} = [];    # recursion guard

    my (%seen, @classes);
    for my $cid ($self->_ordered_call_sites($sub)) {
        my $call = $self->{calls}{$cid};
        my $arg = $call->{args}{$arg_pos} or next;
        for my $class (@{ $self->_arg_classes($arg, $call, $depth) }) {
            push @classes, $class unless $seen{$class}++;
        }
    }

    $self->{class_param_memo}{$key} = \@classes;
    return \@classes;
}

# The classes an argument expression can carry: a construction in the argument
# itself, or the classes of the variables it references.
sub _arg_classes {
    my ($self, $arg, $call, $depth) = @_;
    return [] if $depth > $MAX_HOPS;

    my $direct = $self->_expression_class(
        $arg->{text}, $arg->{nested_calls}, $call->{package});
    return [$direct] if defined $direct;

    my (%seen, @classes);
    for my $ref (@{ $self->{owner_refs}{ 'arg:' . $arg->{id} } || [] }) {
        for my $class (@{ $self->_var_classes($ref->{var}, $call->{sub},
                $call->{line}, $depth) }) {
            push @classes, $class unless $seen{$class}++;
        }
    }
    return \@classes;
}

# Call sites of a subroutine in source order: file path, line, column, id.
# Parameter classes take their classes in this order.
sub _ordered_call_sites {
    my ($self, $sub) = @_;
    my @cids = @{ $self->{call_sites}{$sub} || [] };
    return @cids if @cids < 2;
    my %seen;
    @cids = grep { !$seen{$_}++ } @cids;
    return sort {
        my $a_row = $self->{calls}{$a};
        my $b_row = $self->{calls}{$b};
        ($self->{file_path}{ $a_row->{file} } // '')
            cmp ($self->{file_path}{ $b_row->{file} } // '')
            || ($a_row->{line} // 0) <=> ($b_row->{line} // 0)
            || ($a_row->{col} // 0) <=> ($b_row->{col} // 0)
            || $a <=> $b
    } @cids;
}

# Resolve call targets until they settle.  Every round recomputes the target
# each call should have from the class information available now, so a method
# call first resolved by the package or name fallback is retargeted once the
# caller-supplied class names its own method.  Calls are visited in id order,
# and a parameter's classes in call-site order, so the result does not depend
# on hash iteration order.
sub _resolve_calls {
    my ($self) = @_;
    my @cids = sort { $a <=> $b } keys %{ $self->{calls} };

    for my $round (1 .. $MAX_HOPS * 2) {
        $self->{class_memo} = {};
        $self->{class_param_memo} = {};
        my $changed = 0;
        for my $cid (@cids) {
            my $call = $self->{calls}{$cid};
            my $want = $self->_resolve_sub($call);
            my $have = $call->{target};
            next if defined $want && defined $have && $want == $have;
            next if !defined $want && !defined $have;
            if (defined $have) {
                my $sites = $self->{call_sites}{$have} || [];
                @$sites = grep { $_ != $cid } @$sites;
                delete $call->{target};
            }
            if (defined $want) {
                $call->{target} = $want;
                push @{ $self->{call_sites}{$want} }, $cid;
            }
            $changed++;
        }
        last if !$changed;
    }
    return 1;
}

sub _resolve_sub {
    my ($self, $call) = @_;
    my $name = $call->{name};
    return undef unless defined $name && length $name;

    # `$obj->method` where $obj was built as `Class->new` or `bless ..., Class`,
    # in this file or in the caller that passed the object in.  This comes
    # before the builtin check: a method may share a name with a builtin
    # (write, select, open) and still be the class's own sub.
    if ($call->{is_method} && defined $call->{invocant}) {
        my $vid = $self->{var_by_node}{ $call->{invocant} };
        for my $class (defined $vid
            ? @{ $self->_var_classes($vid, $call->{sub}, $call->{line}, 0) }
            : ()) {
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

    # A method call is not resolved by the name of a lone sub elsewhere in the
    # project: without a class, a package or a namespace on the call, a sub
    # that merely shares the name is not its target.  `$obj->save` is not
    # Some::Other::save, however few subs are called save.
    return undef if $call->{is_method};

    my $list = $self->{sub_by_name}{$name};
    return $list->[0] if $list && @$list == 1;
    return undef;
}

# ---------------------------------------------------------------------------
# Taint queries
# ---------------------------------------------------------------------------

# Where does data assigned to one subscript chain sit inside a read?
#
# A subscript chain names a slot of a value: $h{k}, $a[0], $obj->{k}.  A file
# path stored in $query->{file} is not the SQL built from $query->{select}, so
# taint follows the slot, not the whole container.  $data is the chain from the
# container to the tainted value, $read the chain the read takes.  Returns ''
# when the read is the tainted value (or reaches into it), the remaining chain
# when the read is a container that holds the taint, and undef when the read
# cannot see it.
sub _slot_under {
    my ($data, $read) = @_;
    $data = '' unless defined $data;
    $read = '' unless defined $read;
    return '' if $data eq '';
    return $data if $read eq '';
    return '' if index($read, $data) == 0;
    return substr($data, length $read) if index($data, $read) == 0;
    return undef;
}

# The newest assignment that writes the read's slot decides it: tainted if
# its value is, untainted if it overwrote the slot, and irrelevant when it
# writes some other slot of the container.
sub _from_assignments {
    my ($self, $list, $read, $depth) = @_;

    for my $assignment (@$list) {
        my $chain = defined $assignment->{lhs_handle}
            ? $assignment->{lhs_handle} : '';
        my @res = $self->_owner('assignment', $assignment->{id}, $depth);
        my $inner = $res[0] && defined $res[4] ? $res[4] : '';
        my $here  = _slot_under($chain . $inner, $read);

        if ($res[0] && defined $here) {
            $res[4] = $here;
            return @res;
        }
        next unless defined $here;

        # A write to the whole variable, or to a slot the read takes (or a
        # container above it), replaces whatever an older assignment put
        # there; a write to another slot leaves this one alone.
        return (0) if $chain eq ''
            || ($read ne '' && index($read, $chain) == 0);
    }
    return ();
}

# Is this variable tainted at ($sub, $line), for a read of $read?
sub _var_tainted {
    my ($self, $vid, $sub, $line, $depth, $read) = @_;
    $line = 0 unless defined $line;
    $read = '' unless defined $read;
    return (0) if $depth > $MAX_HOPS;

    # A validation guard earlier in the file makes the variable safe.
    if (my $guards = $self->{guarded}{$vid}) {
        return (0) if grep { $_ <= $line } @$guards;
    }

    if (my $perm = $self->{perm_tainted}{$vid}) {
        my $path = [ $self->_step($perm->{witness}, 'source',
            $perm->{description} // "user input reaches $perm->{via}") ];
        return (1, $perm->{witness}, $perm->{via}, $path, '');
    }

    my $key = join(':', $vid, $sub // '', $line, $read);
    return @{ $self->{vmemo}{$key} } if exists $self->{vmemo}{$key};
    $self->{vmemo}{$key} = [0];

    my $all = $self->{assign_by_var}{$vid} || [];

    # The most recent assignment before this use, in the same subroutine.
    my @same = sort {
        ($b->{line} // 0) <=> ($a->{line} // 0) || $b->{id} <=> $a->{id}
    } grep {
        defined $sub && defined $_->{sub} && $_->{sub} == $sub
            && (defined $_->{line} ? $_->{line} <= $line : 0)
    } @$all;
    if (@same) {
        my @res = $self->_from_assignments(\@same, $read, $depth);
        if (@res) {
            $self->{vmemo}{$key} = \@res;
            return @res;
        }
    }

    # A parameter of this subroutine.  The argument's taint sits at a slot of
    # the parameter, so the read has to reach that slot.
    if (defined $sub && exists $self->{param_pos}{ $sub . ':' . $vid }) {
        my $pos = $self->{param_pos}{ $sub . ':' . $vid };
        my @res = $self->_param_tainted($sub, $pos, $depth + 1);
        if ($res[0]) {
            my $here = _slot_under(defined $res[4] ? $res[4] : '', $read);
            if (defined $here) {
                $res[4] = $here;
                $self->{vmemo}{$key} = \@res;
                return @res;
            }
        }
    }

    # Any assignment anywhere (package variables, other subroutines).
    my @before = grep {
        (defined $_->{line} ? $_->{line} : 0) <= $line
    } @$all;
    my @pool = sort {
        ($b->{line} // 0) <=> ($a->{line} // 0) || $b->{id} <=> $a->{id}
    } (@before ? @before : @$all);
    my @res = $self->_from_assignments(\@pool, $read, $depth);
    if (@res) {
        $self->{vmemo}{$key} = \@res;
        return @res;
    }

    $self->{vmemo}{$key} = [0];
    return (0);
}

# Is parameter $pos of $sub bound to tainted data at any call site?
sub _param_tainted {
    my ($self, $sub, $pos, $depth) = @_;
    return (0) if $depth > $MAX_HOPS;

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
        my @res = $self->_owner('arg', $arg->{id}, $depth);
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
    return (0) if $depth > $MAX_HOPS;

    my $key = "$kind:$id";
    return @{ $self->{memo}{$key} } if exists $self->{memo}{$key};
    $self->{memo}{$key} = [0];

    my $owner =
          $kind eq 'assignment' ? $self->{assignments}{$id}
        : $kind eq 'arg'        ? $self->{arg_by_id}{$id}
        : $kind eq 'return'     ? $self->{return_by_id}{$id}
        :                         undef;

    return (0) unless $owner;

    if (CodeQL4Perl::Extractor::sanitizes_kind(
            $owner->{sanitized}, $owner->{sanitizes}, $self->{sink_kind})) {
        $self->{memo}{$key} = [0];
        return (0);
    }

    # A direct source annotation on the expression itself.
    if ($owner->{source}) {
        my $witness = $owner->{node} // $owner->{value};
        my $path = [ $self->_step($witness, 'source', $owner->{source}) ];
        $self->{memo}{$key} =
            [ 1, $witness, $self->{var_names}{ $owner->{var} }, $path, '' ];
        return @{ $self->{memo}{$key} };
    }

    my $line = $owner->{line};
    $line = $self->{db}->node_line($owner->{node}) unless defined $line;
    $line = 0 unless defined $line;

    # A method call's result does not inherit its receiver: `$obj->label` reads
    # the object's own data, so user input that reached $obj does not by itself
    # reach what the call returns.  Real flows into a result come from the
    # call's arguments (pass-through) or from the callee's return statements.
    my %invocant;
    for my $cid (split /,/, ($owner->{nested_calls} // '')) {
        next unless length $cid;
        my $call = $self->{calls}{$cid} or next;
        $invocant{ $call->{invocant} } = 1
            if $call->{is_method} && defined $call->{invocant};
    }

    for my $ref (@{ $self->{owner_refs}{$key} || [] }) {
        next if defined $ref->{node} && $invocant{ $ref->{node} };
        # A key chooses which slot is read; it is not part of the value, so
        # its taint does not taint the value the slot holds.
        next if ($ref->{kind} // '') eq 'subscript';
        my $vid  = $ref->{var};
        my $slot = defined $ref->{node} ? $self->{read_handle}{ $ref->{node} } : undef;
        my ($tainted, $witness, $via, $path, $inner) =
            $self->_var_tainted($vid, $owner->{sub}, $line, $depth, $slot);
        next unless $tainted;

        my @path = @{ $path || [] };
        if (($ref->{kind} // '') eq 'interpolation' && defined $ref->{node}) {
            my $name = $self->{var_names}{$vid} // 'a value';
            $self->_append(\@path, $ref->{node}, 'interpolation',
                "$name is interpolated into a string");
            # The string holds whatever the slot holds, whatever its shape.
            $inner = '';
        }
        $self->_append_owner(\@path, $kind, $owner);

        $via //= $self->{var_names}{$vid};
        $self->{memo}{$key} = [ 1, $witness, $via, \@path, $inner // '' ];
        return @{ $self->{memo}{$key} };
    }

    for my $cid (split /,/, ($owner->{nested_calls} // '')) {
        next unless length $cid;
        my ($tainted, $witness, $via, $path, $inner) =
            $self->_call_tainted($cid, $depth);
        if ($tainted) {
            my @path = @{ $path || [] };
            $self->_append_owner(\@path, $kind, $owner);
            $via //= $self->{var_names}{ $owner->{var} };
            $self->{memo}{$key} = [ 1, $witness, $via, \@path, $inner // '' ];
            return @{ $self->{memo}{$key} };
        }
    }

    return (0);
}

# Does a call return tainted data?
sub _call_tainted {
    my ($self, $cid, $depth) = @_;
    return (0) if $depth > $MAX_HOPS;

    my $key = "call:$cid";
    return @{ $self->{memo}{$key} } if exists $self->{memo}{$key};
    $self->{memo}{$key} = [0];

    my $call = $self->{calls}{$cid} or return (0);

    if (my $src = $self->{source_node}{ $call->{node} }) {
        my $path = [ $self->_step($call->{node}, 'source', $src->{description}) ];
        $self->{memo}{$key} = [ 1, $call->{node}, $src->{description}, $path, '' ];
        return @{ $self->{memo}{$key} };
    }

    if (defined $call->{name}) {
        my $kinds = CodeQL4Perl::Extractor::sanitizer_kinds($call->{name});
        return (0) if defined $kinds
            && CodeQL4Perl::Extractor::sanitizes_kind(
                1, $kinds, $self->{sink_kind});
    }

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

    # A method call whose receiver class is unknown is not guessed at when the
    # project defines a sub of that name: passing the argument through would
    # claim the call returns it, which the definition may well not do
    # (`$cache->get($spec)` is not Extract::get returning `$spec`).  A class
    # named in the source (`Mojo::File->new($path)`) is a library call the
    # project does not define, and a name the project never defines keeps the
    # conservative pass-through either way, so `$file->child($path)` is still
    # followed.
    if ($call->{is_method} && defined $call->{name}
        && !(defined $call->{namespace} && length $call->{namespace})
        && @{ $self->{sub_by_name}{ $call->{name} } || [] }) {
        return (0);
    }

    # `expr or die "..."` is a guard: die never returns, so its message is not
    # a value the expression carries, even when the message interpolates input.
    # A method named die is an ordinary call.
    return (0) if !$call->{is_method} && ($call->{name} // '') eq 'die';

    # Otherwise the call passes its arguments through.
    for my $pos (sort { $a <=> $b } keys %{ $call->{args} }) {
        my @res = $self->_owner('arg', $call->{args}{$pos}{id}, $depth);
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
