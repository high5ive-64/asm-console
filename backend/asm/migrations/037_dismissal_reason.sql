-- #516: why a finding was marked a false positive, a key of findings.FP_REASONS. Findings marked before this keep NULL:
-- "No reason recorded".
ALTER TABLE findings ADD COLUMN status_reason TEXT;
