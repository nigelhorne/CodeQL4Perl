/**
 * @name Hard-coded credentials
 * @description A password, secret, key or token is assigned a literal value.
 * @kind problem
 * @id perl/hardcoded-credentials
 * @problem.severity error
 * @precision medium
 * @tags security external/cwe/cwe-798
 */

from Assignment a, StringLiteral s
where a.value = s.node
  and matches(a.name, "^[^@%]")
  and matches(a.name, "(?i)pass(?:word|wd|phrase)|secret|api_?key|access_?key|auth_?token|credential|private_?key")
  and length(s.value) >= 4
select a, s, "Hard-coded credential: " + a.name + " is assigned the literal value '" + s.value + "'"
