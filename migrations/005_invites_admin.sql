-- v6: Invites page. Run ONCE (ALTER TABLEs are not idempotent), after a D1 export.
ALTER TABLE invites ADD COLUMN hint TEXT;   -- first 4 hex chars of the code (identification only; 16 of 100 bits)
ALTER TABLE invites ADD COLUMN note TEXT;   -- free-form owner note (untrusted text: always escaped)
