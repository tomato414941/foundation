-- Account merging is no longer supported; pending merge proofs and retired-principal columns are removed.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM principals WHERE retired_at IS NOT NULL OR merged_into IS NOT NULL) THEN
    RAISE EXCEPTION 'Cannot drop retired_at/merged_into while retired or merged principals exist.';
  END IF;
END $$;
DELETE FROM challenges WHERE kind = 'merge' OR (kind = 'email' AND data ? 'mergeTo');
ALTER TABLE principals DROP COLUMN retired_at, DROP COLUMN merged_into;
