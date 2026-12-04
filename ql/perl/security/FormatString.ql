/**
 * @name Format string
 * @description Untrusted input is used as a printf/sprintf format string.
 * @kind path-problem
 * @id perl/format-string
 * @problem.severity error
 * @precision medium
 * @tags security external/cwe/cwe-134
 */

import perl.security.taint

from Call c, TaintFlow f
where f.kind = "FormatString"
  and c.id = f.call
select c, f.source, f.sink,
  "Format string: user input '" + f.via + "' is used as the format of " + c.name + "()"
