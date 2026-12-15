-- Services and connection methods now come solely from the built-in catalog.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM resources WHERE kind IN ('service', 'method')) THEN
    RAISE EXCEPTION 'Cannot restrict resources.kind to item while custom service or method resources exist.';
  END IF;
  IF EXISTS (
    SELECT 1 FROM resources
    WHERE kind = 'item' AND (
      data->'connection'->>'methodId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' OR
      data->'application'->>'methodId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    )
  ) THEN
    RAISE EXCEPTION 'Cannot remove custom methods while items still reference a custom method UUID.';
  END IF;
END $$;
ALTER TABLE resources DROP CONSTRAINT IF EXISTS resources_kind_check;
ALTER TABLE resources ADD CONSTRAINT resources_kind_check CHECK (kind = 'item');
