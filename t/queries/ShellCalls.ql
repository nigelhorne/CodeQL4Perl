/**
 * @name Shell invocations
 * @description Lists every place a shell command can be started.
 * @kind problem
 * @id example/shell-calls
 * @problem.severity note
 */

from Call c
where c.name in ("system", "exec", "qx")
select c, "shell invocation via " + c.name + "() in " + file(c) + " at line " + line(c)
