-- #102: the CPE a CVE finding came from (intel stage, per fingerprinted technology), so Inventory and Triage
-- colour a technology chip by it instead of by the product name in the finding's text.
ALTER TABLE findings ADD COLUMN cpe TEXT;
