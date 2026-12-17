-- Foundation schema 001
CREATE TABLE system_settings (
  name text PRIMARY KEY,
  value jsonb NOT NULL
);
CREATE TABLE principals (
  id uuid PRIMARY KEY,
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  public_key jsonb,
  -- Whom this principal belongs to, if anyone. Its owner acts as it; one who owns principals is not removed.
  owner_id uuid REFERENCES principals(id) ON DELETE RESTRICT CHECK (owner_id <> id),
  -- When it came to its owner, kept by stamp_owned_at.
  owned_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT principals_owned_at CHECK ((owner_id IS NULL) = (owned_at IS NULL))
);
CREATE INDEX principals_owner ON principals(owner_id) WHERE owner_id IS NOT NULL;
CREATE TABLE credentials (
  id uuid PRIMARY KEY,
  principal_id uuid NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('email','passkey','key')),
  name text NOT NULL,
  identifier text NOT NULL UNIQUE,
  data jsonb NOT NULL DEFAULT '{}',
  private_wrap text,
  expires_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz
);
CREATE INDEX credentials_principal ON credentials(principal_id);
CREATE TABLE sessions (
  id uuid PRIMARY KEY,
  token_hash text NOT NULL UNIQUE,
  principal_id uuid NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  credential_id uuid REFERENCES credentials(id) ON DELETE CASCADE,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE challenges (
  id uuid PRIMARY KEY,
  kind text NOT NULL,
  browser_hash text,
  principal_id uuid REFERENCES principals(id) ON DELETE CASCADE,
  data jsonb NOT NULL,
  attempts integer NOT NULL DEFAULT 0,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE resources (
  id uuid PRIMARY KEY,
  owner_id uuid NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  -- When it came to its owner, kept by stamp_owned_at.
  owned_at timestamptz NOT NULL,
  kind text NOT NULL CHECK (kind = 'item'),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  data jsonb NOT NULL,
  version integer NOT NULL DEFAULT 1,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX resources_owner ON resources(owner_id,kind,created_at,id);
-- When each principal and thing came to its owner: when it was made there, taken on or passed on, kept as the owner
-- changes, whichever way it changes. A principal without an owner has none.
CREATE FUNCTION stamp_owned_at() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' OR NEW.owner_id IS DISTINCT FROM OLD.owner_id THEN
    NEW.owned_at := CASE WHEN NEW.owner_id IS NULL THEN NULL ELSE now() END;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER principals_owned_at BEFORE INSERT OR UPDATE OF owner_id ON principals
  FOR EACH ROW EXECUTE FUNCTION stamp_owned_at();
CREATE TRIGGER resources_owned_at BEFORE INSERT OR UPDATE OF owner_id ON resources
  FOR EACH ROW EXECUTE FUNCTION stamp_owned_at();
CREATE TABLE relations (
  subject_id uuid NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  relation text NOT NULL,
  principal_id uuid REFERENCES principals(id) ON DELETE CASCADE,
  resource_id uuid REFERENCES resources(id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK ((principal_id IS NULL) <> (resource_id IS NULL)),
  CONSTRAINT relations_role_check CHECK (
    (principal_id IS NULL OR relation IN ('member', 'delegate')) AND
    (resource_id IS NULL OR relation IN ('reader', 'revealer', 'editor'))
  ),
  CHECK (subject_id <> principal_id)
);
CREATE UNIQUE INDEX relations_on_principal ON relations(principal_id, relation, subject_id) WHERE principal_id IS NOT NULL;
CREATE UNIQUE INDEX relations_on_resource ON relations(resource_id, relation, subject_id) WHERE resource_id IS NOT NULL;
CREATE INDEX relations_subject ON relations(subject_id, relation);
CREATE UNIQUE INDEX resources_name ON resources(owner_id,kind,name,(kind='item' AND data->>'kind'='application'))
  WHERE NOT (kind='item' AND data->>'kind'='connection');
-- What a hidden value kept apart from its item holds: segments a device encrypted and put in order. It belongs to whoever
-- put it until a save of theirs names it, then to that item; once no value keeps it, it is released and removed.
CREATE TABLE value_contents (
  id uuid PRIMARY KEY,
  creator_id uuid NOT NULL,
  resource_id uuid REFERENCES resources(id) ON DELETE SET NULL,
  replaces_id uuid,
  segments integer NOT NULL DEFAULT 0 CHECK (segments >= 0),
  last_bytes integer NOT NULL DEFAULT 0 CHECK (last_bytes >= 0),
  released_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX value_contents_resource ON value_contents(resource_id) WHERE resource_id IS NOT NULL;
CREATE INDEX value_contents_unkept ON value_contents(created_at) WHERE resource_id IS NULL;
CREATE INDEX value_contents_pending_creator ON value_contents(creator_id)
  WHERE resource_id IS NULL AND released_at IS NULL;
CREATE UNIQUE INDEX value_contents_pending_replacement ON value_contents(replaces_id)
  WHERE resource_id IS NULL AND released_at IS NULL AND replaces_id IS NOT NULL;
CREATE TABLE value_content_segments (
  key text PRIMARY KEY,
  content_id uuid REFERENCES value_contents(id) ON DELETE CASCADE,
  segment_index integer NOT NULL CHECK (segment_index >= 0),
  state text NOT NULL CHECK (state IN ('writing', 'stored', 'discarded')),
  growth integer NOT NULL DEFAULT 0 CHECK (growth >= 0),
  retry_at timestamptz NOT NULL DEFAULT now(),
  CHECK (content_id IS NOT NULL OR state = 'discarded')
);
CREATE INDEX value_content_segments_content ON value_content_segments(content_id);
CREATE UNIQUE INDEX value_content_segments_writing ON value_content_segments(content_id) WHERE state = 'writing';
CREATE UNIQUE INDEX value_content_segments_stored ON value_content_segments(content_id,segment_index) WHERE state = 'stored';
CREATE INDEX value_content_segments_retry ON value_content_segments(retry_at,key) WHERE state <> 'stored';
-- A content is released however its value stops keeping it: saved without it, or deleted with its item.
CREATE FUNCTION release_content() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.resource_id IS NOT NULL AND NEW.resource_id IS NULL THEN
    NEW.released_at := now();
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER value_contents_released BEFORE UPDATE ON value_contents
  FOR EACH ROW EXECUTE FUNCTION release_content();
CREATE TABLE resource_references (
  resource_id uuid NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
  referenced_id uuid NOT NULL REFERENCES resources(id) ON DELETE RESTRICT,
  PRIMARY KEY(resource_id,referenced_id),
  CHECK (resource_id <> referenced_id)
);
-- The records of what principals did name who acted by id alone: deleting a principal neither waits for them nor
-- removes them from the history of others. What a principal owns still goes with it.
-- A request asks a principal, or whoever enters its code, to make an operation. Who asked and what it asked for are kept
-- encrypted in its record; it ends approved, declined, withdrawn or expired.
CREATE TABLE requests (
  id uuid PRIMARY KEY,
  from_id uuid NOT NULL,
  to_id uuid,
  owner_id uuid REFERENCES principals(id) ON DELETE CASCADE,
  message text NOT NULL DEFAULT '',
  operation_record text NOT NULL,
  code_hash text,
  attempts integer NOT NULL DEFAULT 0,
  state text NOT NULL CHECK(state IN ('pending','approved','declined','withdrawn','expired')),
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  answered_at timestamptz,
  answered_by uuid
);
CREATE INDEX requests_from ON requests(from_id,created_at DESC);
CREATE INDEX requests_to ON requests(to_id,state,created_at DESC);
-- An operation changes something in Foundation. Its input, result and the sign-in it was made with are kept encrypted
-- in its record; one made by approval identifies its request.
CREATE TABLE operations (
  id uuid PRIMARY KEY,
  request_id uuid UNIQUE REFERENCES requests(id) ON DELETE CASCADE,
  owner_id uuid REFERENCES principals(id) ON DELETE CASCADE,
  actor_id uuid NOT NULL,
  name text NOT NULL,
  state text NOT NULL CHECK(state IN ('stopped','in_progress','succeeded','failed','uncertain','cancelled')),
  record text NOT NULL,
  revision integer NOT NULL DEFAULT 1,
  lease_token uuid,
  lease_until timestamptz,
  expires_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX operations_actor ON operations(actor_id,created_at DESC);
CREATE INDEX operations_owner ON operations(owner_id,created_at DESC);
CREATE TABLE schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE operation_continuations (
  id uuid PRIMARY KEY,
  actor_id uuid NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  revision integer NOT NULL,
  envelope jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE integration_settings (
  principal_id uuid PRIMARY KEY REFERENCES principals(id) ON DELETE CASCADE,
  settings jsonb NOT NULL
);
CREATE TABLE audit_log (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  owner_id uuid NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  actor_id uuid,
  action text NOT NULL,
  target_id uuid,
  details jsonb NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_owner ON audit_log(owner_id,id DESC);
CREATE TABLE resource_custody (
  resource_id uuid PRIMARY KEY REFERENCES resources(id) ON DELETE CASCADE,
  content jsonb NOT NULL
);
CREATE TABLE connection_operations (
  id uuid PRIMARY KEY,
  resource_id uuid NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
  renewer_id uuid NOT NULL,
  expected_revision integer NOT NULL,
  state text NOT NULL CHECK(state IN ('prepared','in_flight','committed','uncertain','aborted')),
  fence bigint GENERATED ALWAYS AS IDENTITY,
  result jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX connection_current_operation ON connection_operations(resource_id) WHERE state IN ('prepared','in_flight','uncertain');
CREATE TABLE oauth_relays (
  id uuid PRIMARY KEY,
  operation_id uuid NOT NULL REFERENCES operations(id) ON DELETE CASCADE,
  actor_id uuid NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  state_digest text NOT NULL UNIQUE,
  browser_digest text,
  callback_digest text,
  sealed jsonb,
  expires_at timestamptz NOT NULL,
  received_at timestamptz
);
CREATE TABLE transfers (
  id uuid PRIMARY KEY,
  kind text NOT NULL CHECK (kind IN ('item', 'principal')),
  resource_id uuid REFERENCES resources(id) ON DELETE CASCADE,
  principal_id uuid REFERENCES principals(id) ON DELETE CASCADE,
  from_id uuid NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  from_owner_id uuid NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  to_id uuid NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  state text NOT NULL CHECK (state IN ('pending', 'accepted', 'completed', 'declined', 'cancelled', 'expired')),
  accepted_by uuid REFERENCES principals(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  accepted_at timestamptz,
  completed_at timestamptz,
  ended_at timestamptz,
  CHECK ((kind = 'item' AND resource_id IS NOT NULL AND principal_id IS NULL)
      OR (kind = 'principal' AND principal_id IS NOT NULL AND resource_id IS NULL))
);
CREATE UNIQUE INDEX transfers_active_resource
  ON transfers (resource_id)
  WHERE resource_id IS NOT NULL AND state IN ('pending', 'accepted');
CREATE UNIQUE INDEX transfers_active_principal
  ON transfers (principal_id)
  WHERE principal_id IS NOT NULL AND state IN ('pending', 'accepted');
CREATE INDEX transfers_from_state ON transfers (from_id, state);
CREATE INDEX transfers_to_state ON transfers (to_id, state);
CREATE INDEX transfers_from_owner_state ON transfers (from_owner_id, state);
CREATE INDEX transfers_expires_at ON transfers (expires_at) WHERE state IN ('pending', 'accepted');
