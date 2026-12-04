/**
 * @name SQL injection
 * @description Untrusted input is interpolated into a SQL statement.
 * @kind path-problem
 * @id perl/sql-injection
 * @problem.severity error
 * @precision high
 * @tags security external/cwe/cwe-89
 */

import perl.security.taint

from Call c, TaintFlow f
where f.kind = "SqlInjection"
  and c.id = f.call
select c, f.source, f.sink,
  "SQL injection: user input '" + f.via + "' is interpolated into the query passed to " + c.name + "()"
