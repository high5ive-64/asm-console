-- #422: the rating rules changed, so the ratings kept for Home and the trend chart (migration 022) are worked out again when next
-- read. The table holds nothing else. Any later change to those rules needs the same.
DELETE FROM overview_cache;
