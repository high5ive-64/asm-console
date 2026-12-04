-- NVD CVSS base score per CVE finding (was only concatenated into evidence text). NULL when NVD has no score.
ALTER TABLE findings ADD COLUMN cvss REAL;
