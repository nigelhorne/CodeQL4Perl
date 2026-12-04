/**
 * @name Path traversal
 * @description Untrusted input controls a filesystem path, allowing access to
 *              files outside the intended directory.
 * @kind path-problem
 * @id perl/path-traversal
 * @problem.severity error
 * @precision medium
 * @tags security external/cwe/cwe-22
 */

import perl.security.taint

from Call c, TaintFlow f
where f.kind = "PathTraversal"
  and c.id = f.call
select c, f.source, f.sink,
  "Path traversal: user input '" + f.via + "' controls the file path used by " + c.name + "()"
