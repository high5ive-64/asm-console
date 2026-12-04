-- security.txt presence per host (BBOT securitytxt module): the Contact/URL found, or NULL if none advertised.
ALTER TABLE assets ADD COLUMN security_txt TEXT;
