DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM relations
    WHERE (principal_id IS NOT NULL AND relation NOT IN ('member', 'delegate'))
       OR (resource_id IS NOT NULL AND relation NOT IN ('reader', 'revealer', 'editor'))
  ) THEN
    RAISE EXCEPTION 'Cannot restrict relations while roles invalid for their targets exist.';
  END IF;
END $$;
ALTER TABLE relations DROP CONSTRAINT IF EXISTS relations_relation_check;
ALTER TABLE relations ADD CONSTRAINT relations_role_check CHECK (
    (principal_id IS NULL OR relation IN ('member', 'delegate')) AND
    (resource_id IS NULL OR relation IN ('reader', 'revealer', 'editor'))
  );
