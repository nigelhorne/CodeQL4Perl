/**
 * @name Hard-coded credentials
 * @description A password, secret, key or token is assigned a literal value.
 * @kind problem
 * @id perl/hardcoded-credentials
 * @problem.severity error
 * @precision medium
 * @tags security external/cwe/cwe-798
 */

from Assignment a, StringLiteral s, Node n
where a.value = s.node
  and n.id = s.node
  // A pattern compiled with qr// is not a secret: a name such as
  // $API_KEY_RE usually holds the shape of a valid key, not a key.
  and n.kind != "RegexLiteral"
  and length(s.value) >= 4
  // A resource locator is not a secret: path:/private/secret-file.csv,
  // table:sales and https://host/... name where data lives, not a credential.
  // A bare file path is not one either.
  and not matches(s.value, "^(?:[A-Za-z][A-Za-z0-9+.-]*:|/|\./|\.\./|~/)")
  // A literal in a test file under t/ is a fixture the scanner is meant to
  // read, not a secret.
  and not matches(a.file, "(?:^|/)t/")
  and (
        (matches(a.name, "^[^@%]")
         and matches(a.name, "(?i)pass(?:word|wd|phrase)|secret|api_?key|access_?key|auth_?token|credential|private_?key"))
     or matches(a.lhs_handle,
          "(?i)\\{\\s*['\"]?\\w*(?:pass(?:word|wd|phrase)|secret|api_?key|access_?key|auth_?token|credential|private_?key)\\w*['\"]?\\s*\\}")
      )
select a, s, "Hard-coded credential: " + a.name + a.lhs_handle + " is assigned the literal value '" + s.value + "'"
