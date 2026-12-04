use strict;
use warnings;
use Test::More;
use lib 'lib';

use CodeQL4Perl::Interpolate;

sub vars {
    my ($text) = @_;
    my $parts = CodeQL4Perl::Interpolate::scan($text);
    return [ map { $_->{name} } grep { $_->{type} eq 'var' } @$parts ];
}

is_deeply(vars('plain text'), [], 'no interpolation in plain text');

is_deeply(vars('ls $dir -l'), ['$dir'], 'simple scalar interpolation');

is_deeply(vars('$a and @b'), ['$a', '@b'], 'scalar and array interpolation');

is_deeply(vars('$h{key}'), ['$h'], 'hash element interpolation');

is_deeply(vars('${name}'), ['$name'], 'braced variable interpolation');

is_deeply(vars('$Foo::bar'), ['$Foo::bar'], 'package-qualified variable');

is_deeply(vars('\$escaped and \@also'), [], 'escaped sigils are not interpolation');

is_deeply(vars('$ENV{PATH}'), ['$ENV'], 'environment variable');

is_deeply(vars('$_ and $1'), ['$_', '$1'], 'punctuation variables');

is_deeply(vars('$obj->{k}'), ['$obj'], 'arrow subscript');

is_deeply(vars('$h{ $key }'), ['$h', '$key'], 'variable inside a subscript');

is_deeply(vars('@$ref'), ['$ref'], 'dereference of a reference');

is_deeply(vars("a\nb\n\$last"), ['$last'], 'multi-line string');

# A `$#` that is not followed by an array name used to make the scanner spin
# forever (App-Test-Generator's SchemaExtractor has `$#$ref`).
is_deeply(vars('$#$ref'), ['$ref'], '$# followed by a reference does not hang');
is_deeply(vars('$#'), [], 'a bare $# is not a variable');
is_deeply(vars('$# and $x'), ['$x'], '$# followed by text still scans the rest');
is_deeply(vars('$#array'), [], 'last-index syntax is not a name of interest');

# Positions: the interpolation's line and column inside the literal.
my $parts = CodeQL4Perl::Interpolate::scan("one\ntwo \$x", line => 10, col => 1);
my ($var) = grep { $_->{type} eq 'var' } @$parts;
is($var->{line}, 11, 'line advances inside a multi-line literal');
is($var->{col}, 5, 'column is correct on the second line');

# A handle records the subscript chain.
my $p2 = CodeQL4Perl::Interpolate::scan('$h{a}{b}[0]');
my ($h) = grep { $_->{type} eq 'var' } @$p2;
is($h->{handle}, '{a}{b}[0]', 'subscript chain is kept as the handle');

done_testing();
