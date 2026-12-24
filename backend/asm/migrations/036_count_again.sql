-- #428: the counts of hosts with a possible takeover or weak DMARC changed, so the copies kept for Home and the trend chart
-- (migration 022) are worked out again when next read. The table holds nothing else.
DELETE FROM overview_cache;
