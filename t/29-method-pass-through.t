use strict;
use warnings;
use Test::More;
use lib 'lib';

use File::Temp ();
use CodeQL4Perl::Database;
use CodeQL4Perl::Extractor;
use CodeQL4Perl::Taint;

# Flow kinds found for a snippet that takes $x from the command line.
sub kinds_for {
    my ($body) = @_;
    my $tmp = File::Temp->newdir(CLEANUP => 1);
    my $db  = CodeQL4Perl::Database->create("$tmp", overwrite => 1);
    my $ex  = CodeQL4Perl::Extractor->new(db => $db);
    $db->begin;
    $ex->extract_source('t.pl', "my \$x = \$ARGV[0];\n$body\n");
    $db->commit;
    CodeQL4Perl::Taint->new(db => $db)->run;
    my $rows = $db->select_all(
        'SELECT DISTINCT kind FROM taint_flows ORDER BY kind');
    return [ map { $_->{kind} } @$rows ];
}

# An unresolved method call whose name the project defines is not assumed to
# return its argument.  The receiver's class is unknown here, so the call
# cannot be bound to Store::get, and Store::get builds a fixed name rather
# than handing $spec back: `stat $path` is clean.  Database-BI's
# Dashboard.pm:1557 finding came from the opposite assumption.
my $project_method = <<'END';
package Store;
sub get {
    my ($self, $spec) = @_;
    return '/tmp/cache/' . length($spec) . '.db';
}
package main;
my $cache;
my $path = $cache->get($x);
stat $path;
END
is_deeply(kinds_for($project_method), [],
    'a project method of the same name is not a pass-through');

# The same method reached through an object the extractor can type is bound to
# the class's own sub, and its return value (a literal) is what counts.
my $typed_method = <<'END';
package Store;
sub new { return bless {}, shift }
sub get {
    my ($self, $spec) = @_;
    return '/tmp/cache/fixed.db';
}
package main;
my $cache = Store->new;
my $path = $cache->get($x);
stat $path;
END
is_deeply(kinds_for($typed_method), [],
    'a resolvable method follows its return value, not its argument');

# A resolvable method that does return its argument keeps the flow: the bound
# sub's return statements carry the taint.
my $typed_passthrough = <<'END';
package Store;
sub new { return bless {}, shift }
sub path_of {
    my ($self, $spec) = @_;
    return $spec;
}
package main;
my $cache = Store->new;
my $path = $cache->path_of($x);
stat $path;
END
is_deeply(kinds_for($typed_passthrough), ['PathTraversal'],
    'a resolvable method returning its argument still reports');

# A class named in the source is a library call, not an unknown receiver: the
# project defines no Mojo::File::new, so its argument still passes through.
my $qualified_class_method = <<'END';
my $path = Mojo::File->new($x);
stat $path;
END
is_deeply(kinds_for($qualified_class_method), ['PathTraversal'],
    'a qualified class method still passes its argument through');

# A method the project never defines keeps the conservative pass-through: the
# call may hand its argument back, as Mojo::File->child($path) does.
my $library_method = <<'END';
my $file;
my $path = $file->child($x);
stat $path;
END
is_deeply(kinds_for($library_method), ['PathTraversal'],
    'an unknown library method still passes its argument through');

# A plain function call is unaffected: an unknown one still passes its
# argument through.
my $unknown_function = <<'END';
my $path = wrap($x);
stat $path;
END
is_deeply(kinds_for($unknown_function), ['PathTraversal'],
    'an unknown function call still passes its argument through');

done_testing;
