/**
 * @name Insecure randomness
 * @description A value that looks like a token, password, salt or key is
 *              generated with Perl's rand(), which is not cryptographically
 *              secure.
 * @kind problem
 * @id perl/insecure-randomness
 * @problem.severity warning
 * @precision high
 * @tags security external/cwe/cwe-338
 */

from Call c, Assignment a
where c.assignment = a.id
  and c.name in ("rand", "srand")
  and matches(a.name, "(?i)token|secret|passw|salt|nonce|session|api_?key|csrf")
select c, "Insecure randomness: " + a.name + " is generated with " + c.name + "(), which is not cryptographically secure"
