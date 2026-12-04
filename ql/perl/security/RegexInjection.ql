/**
 * @name Regular expression injection
 * @description Untrusted input becomes part of a compiled regular expression,
 *              allowing pattern injection or catastrophic backtracking.
 * @kind path-problem
 * @id perl/regex-injection
 * @problem.severity warning
 * @precision medium
 * @tags security external/cwe/cwe-1333 external/cwe/cwe-730
 */

import perl.security.taint

from Call c, TaintFlow f
where f.kind = "RegexInjection"
  and c.id = f.call
select c, f.source, f.sink,
  "Regex injection: user input '" + f.via + "' becomes part of a regular expression"
