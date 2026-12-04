/**
 * @name Code injection
 * @description Untrusted input is evaluated as Perl code (string eval, do or
 *              require of a variable).
 * @kind path-problem
 * @id perl/code-injection
 * @problem.severity error
 * @precision high
 * @tags security external/cwe/cwe-95
 */

import perl.security.taint

from Call c, TaintFlow f
where f.kind = "CodeInjection"
  and c.id = f.call
  and c.name in ("eval", "do", "require")
select c, f.source, f.sink,
  "Code injection: user input '" + f.via + "' is executed as Perl code by " + c.name
