use strict;
use warnings;
use Test::More;
use lib 'lib';

use File::Temp ();
use CodeQL4Perl::Database;
use CodeQL4Perl::Extractor;
use CodeQL4Perl::Taint;
use CodeQL4Perl::Engine;
use CodeQL4Perl::QL;
use CodeQL4Perl::Output;
use CodeQL4Perl::CLI;

# Lexical scoping: same-named `my` variables in different subs and blocks must
# be different variables, so taint cannot move between them.
my $root = 't/fixtures-scopes';
my $tmp  = File::Temp->newdir(CLEANUP => 1);
my $db   = CodeQL4Perl::Database->create("$tmp", overwrite => 1, source_root => $root);
my $ex   = CodeQL4Perl::Extractor->new(db => $db);
$db->begin;
$ex->extract_tree($root, CodeQL4Perl::CLI->discover_files($root));
$db->commit;
CodeQL4Perl::Taint->new(db => $db)->run;

my $engine = CodeQL4Perl::Engine->new(db => $db);

sub findings {
    my ($query_file) = @_;
    my $result = $engine->run_query(CodeQL4Perl::QL->parse_file($query_file));
    return [
        map {
            my $loc = CodeQL4Perl::Output::location_for($_);
            $loc ? $loc->{line} : 0
        } @{ $result->{rows} }
    ];
}

# --- findings -----------------------------------------------------------
# 12 leaky_source (tainted $target), 23 two_lexicals ($cmd),
# 34 block_scope (inner $inner), 45 shadowing (outer $v),
# 54 package_user (package $path).
my @got = sort { $a <=> $b } @{ findings('ql/perl/security/CommandInjection.ql') };
is_deeply(\@got, [12, 23, 34, 45, 54],
    'command injection is reported only where the tainted scope reaches a sink');

# The cases that used to collide are now silent.
for my $line (18, 28, 36, 46) {
    ok(!(grep { $_ == $line } @got),
        "line $line is not tainted by a same-named variable from another scope");
}

# Every other query stays quiet: the fixture only has command injection.
for my $query (qw(SqlInjection PathTraversal CodeInjection FormatString RegexInjection)) {
    is(scalar @{ findings("ql/perl/security/$query.ql") }, 0,
        "$query does not fire on the scoping fixture");
}

# --- variable identity --------------------------------------------------
sub vars_named {
    my ($name) = @_;
    return $db->select_all(
        "SELECT v.id, v.name, v.kind, v.scope, n.kind AS scope_kind,
                (SELECT COUNT(*) FROM var_decls d WHERE d.var = v.id) AS decls
         FROM variables v LEFT JOIN nodes n ON n.id = v.scope
         WHERE v.name = ? ORDER BY v.id", $name);
}

my $targets = vars_named('$target');
is(scalar @$targets, 2, '$target exists twice: one lexical, one package variable');
is($targets->[0]{kind}, 'lexical', 'the sub-scoped $target is lexical');
is($targets->[0]{scope_kind}, 'Block', 'a lexical is scoped to a block');
is($targets->[1]{kind}, 'package', 'the unqualified use is the package variable');
is($targets->[1]{scope_kind}, 'File', 'a package variable is scoped to the file');
isnt($targets->[0]{scope}, $targets->[1]{scope}, 'the two $target variables have different scopes');

my $cmds = vars_named('$cmd');
is(scalar @$cmds, 2, 'two subs declaring $cmd get two variables');
isnt($cmds->[0]{id}, $cmds->[1]{id}, 'the two $cmd variables have different ids');
isnt($cmds->[0]{scope}, $cmds->[1]{scope}, 'the two $cmd variables have different scopes');
is_deeply([ map { $_->{kind} } @$cmds ], [qw(lexical lexical)], 'both $cmd variables are lexical');

my $inners = vars_named('$inner');
is(scalar @$inners, 2, 'an if-block $inner is not the same as the package $inner');
is($inners->[0]{scope_kind}, 'Block', 'the block $inner is scoped to its block');

my $vs = vars_named('$v');
is(scalar @$vs, 2, 'a shadowing declaration creates a second $v');
isnt($vs->[0]{scope}, $vs->[1]{scope}, 'the shadowing $v has its own block scope');
is_deeply([ map { $_->{id} } @$vs ], [ sort { $a <=> $b } $vs->[0]{id}, $vs->[1]{id} ],
    'shadowing variables are distinct');

my $paths = vars_named('$path');
is(scalar @$paths, 1, '`our` declares one package variable for the file');
is($paths->[0]{kind}, 'package', '`our` variables are package variables');

# Declarations are attached to the lexical they declare.
for my $name (qw($target $cmd $inner $v)) {
    my $rows = vars_named($name);
    my @lexical = grep { $_->{kind} eq 'lexical' } @$rows;
    ok((grep { $_->{decls} == 1 } @lexical), "$name lexical variables have a declaration");
}

# --- the uses resolve to the right variable ----------------------------
sub var_at_line {
    my ($line) = @_;
    return $db->select_row(
        "SELECT a.var, v.kind, v.name FROM var_accesses a
         JOIN variables v ON v.id = a.var
         JOIN files f ON f.id = a.file
         WHERE f.path LIKE '%lexical.pl' AND a.line = ? AND v.name IN ('\$target', '\$cmd')
         ORDER BY a.id LIMIT 1", $line);
}

my $in_unrelated = var_at_line(18);
is($in_unrelated->{kind}, 'package',
    'the use in unrelated() resolves to the package variable, not the other sub\'s lexical');

my $in_leaky = var_at_line(12);
is($in_leaky->{kind}, 'lexical', 'the use in leaky_source() resolves to its own lexical');
isnt($in_leaky->{var}, $in_unrelated->{var}, 'the two uses are different variables');

# The shadowed use inside the block is the inner $v, the use after it is not.
my @v_uses = @{ $db->select_all(
    "SELECT a.line, a.var FROM var_accesses a
     JOIN variables v ON v.id = a.var
     JOIN files f ON f.id = a.file
     WHERE f.path LIKE '%lexical.pl' AND v.name = '\$v' AND a.mode = 'read'
     ORDER BY a.line") };
my %v_at = map { $_->{line} => $_->{var} } @v_uses;
ok($v_at{43}, 'the use inside the block is recorded');
ok($v_at{45}, 'the use after the block is recorded');
isnt($v_at{43}, $v_at{45}, 'the shadowed use and the later use are different variables');

# --- the flow starts at the right declaration --------------------------
my $flows = $db->select_all(
    "SELECT f.id, f.via, ns.line AS source_line, nt.line AS sink_line
     FROM taint_flows f
     JOIN nodes ns ON ns.id = f.source_node
     JOIN nodes nt ON nt.id = f.sink_node
     WHERE f.kind = 'CommandInjection'
     ORDER BY sink_line");
my %source_for_sink = map { $_->{sink_line} => $_->{source_line} } @$flows;
is($source_for_sink{45}, 40, 'the outer $v flow starts at the outer declaration');
isnt($source_for_sink{45}, 42, 'the flow does not start at the shadowing declaration');
is($source_for_sink{54}, 50, 'the package variable flow starts at its assignment');

# --- the Variable relation exposes scope --------------------------------
my $rel = $db->select_all(
    "SELECT kind, scope_kind FROM Variable WHERE name = '\$cmd' ORDER BY id");
is(scalar @$rel, 2, 'the Variable relation lists both $cmd variables');
is_deeply([ map { $_->{kind} } @$rel ], [qw(lexical lexical)],
    'the Variable relation exposes the kind');
is_deeply([ map { $_->{scope_kind} } @$rel ], [qw(Block Block)],
    'the Variable relation exposes the scope node kind');

$db->finish;
done_testing();
