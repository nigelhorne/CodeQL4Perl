/**
 * @name Unsafe deserialization
 * @description Untrusted input is deserialized, which can instantiate
 *              arbitrary objects and run their destructors.
 * @kind path-problem
 * @id perl/unsafe-deserialization
 * @problem.severity error
 * @precision high
 * @tags security external/cwe/cwe-502
 */

import perl.security.taint

from Call c, TaintFlow f
where f.kind = "UnsafeDeserialization"
  and c.id = f.call
select c, f.source, f.sink,
  "Unsafe deserialization: user input '" + f.via + "' is deserialized by " + c.name + "()"
