package CodeQL4Perl;

# CodeQL for Perl: a CodeQL-style code analysis engine for Perl programs.
#
# The pipeline mirrors CodeQL's:
#
#   1. extract    parse Perl with PPI and write relational facts (a database)
#   2. analyse    compute taint flows from sources to sinks
#   3. query      evaluate QL-style queries against the facts
#   4. report     text, CSV, JSON or SARIF

use strict;
use warnings;

our $VERSION = '1.0.0';

1;
