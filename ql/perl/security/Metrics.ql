/**
 * @name Database metrics
 * @description Counts of the facts extracted from the source tree.
 * @kind metric
 * @id perl/metrics
 */

from Metric m
select m.name, m.value
