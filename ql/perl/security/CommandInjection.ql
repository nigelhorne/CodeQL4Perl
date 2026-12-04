/**
 * @name Shell command injection
 * @description Untrusted input reaches a shell command, letting an attacker
 *              run arbitrary commands.
 * @kind path-problem
 * @id perl/command-injection
 * @problem.severity error
 * @precision high
 * @tags security external/cwe/cwe-78
 */

import perl.security.taint

from Call c, TaintFlow f
where f.kind = "CommandInjection"
  and c.id = f.call
  and c.name in ("system", "exec", "qx", "readpipe", "open")
select c, f.source, f.sink,
  "Shell command injection: '" + f.via + "' comes from user input and reaches " + c.name + "()"
