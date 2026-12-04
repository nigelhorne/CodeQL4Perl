/**
 * @name World-writable file
 * @description chmod() gives a file world-writable or world-readable
 *              permissions.
 * @kind problem
 * @id perl/world-writable-file
 * @problem.severity warning
 * @precision high
 * @tags security external/cwe/cwe-732
 */

from Call c, CallArgument a
where a.call = c.id
  and c.name = "chmod"
  and a.position = 0
  and (matches(a.text, "^\\s*0?[0-7]?777\\s*$")
       or matches(a.text, "^\\s*0?[0-7]?666\\s*$")
       or matches(a.text, "^\\s*0?7777\\s*$"))
select c, "World-writable file: chmod() uses mode " + a.text + ", which lets every user modify the file"
