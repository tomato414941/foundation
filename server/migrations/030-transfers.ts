import type { JsonValue } from '../../shared/contracts.js';
import type { Queryable } from '../database.js';
import type { Vault } from '../vault.js';

type View = Record<string, JsonValue>;
const isView = (value: JsonValue | undefined): value is View =>
  !!value && typeof value === 'object' && !Array.isArray(value);

const TRANSFER_OPS = new Set(['resource.transfer', 'principal.transfer']);

function scrubInput(input: JsonValue | undefined): { value: JsonValue | undefined; changed: boolean } {
  if (!isView(input)) return { value: input, changed: false };
  if (!('content' in input) && !('contents' in input)) return { value: input, changed: false };
  const next: View = { ...input };
  delete next.content;
  delete next.contents;
  return { value: next, changed: true };
}

function scrubActor(actor: JsonValue | undefined): { value: JsonValue | undefined; changed: boolean } {
  if (!isView(actor) || !('agreedBy' in actor)) return { value: actor, changed: false };
  const next: View = { ...actor };
  delete next.agreedBy;
  return { value: next, changed: true };
}

export async function migrateTransfers(db: Queryable, vault: Vault) {
  await db.query(`
    CREATE TABLE IF NOT EXISTS transfers (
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
    CREATE UNIQUE INDEX IF NOT EXISTS transfers_active_resource
      ON transfers (resource_id)
      WHERE resource_id IS NOT NULL AND state IN ('pending', 'accepted');
    CREATE UNIQUE INDEX IF NOT EXISTS transfers_active_principal
      ON transfers (principal_id)
      WHERE principal_id IS NOT NULL AND state IN ('pending', 'accepted');
    CREATE INDEX IF NOT EXISTS transfers_from_state ON transfers (from_id, state);
    CREATE INDEX IF NOT EXISTS transfers_to_state ON transfers (to_id, state);
    CREATE INDEX IF NOT EXISTS transfers_from_owner_state ON transfers (from_owner_id, state);
    CREATE INDEX IF NOT EXISTS transfers_expires_at ON transfers (expires_at) WHERE state IN ('pending', 'accepted');
  `);

  await db.query('DECLARE transfers_requests NO SCROLL CURSOR FOR SELECT id, state, operation_record FROM requests');
  for (;;) {
    const { rows } = await db.query<{ id: string; state: string; operation_record: string }>('FETCH 100 FROM transfers_requests');
    if (!rows.length) break;
    for (const row of rows) {
      const context = 'request:' + row.id;
      const snapshot = await vault.decrypt<View>(row.operation_record, context);
      const operation = isView(snapshot.operation) ? snapshot.operation : undefined;
      const isTransfer = typeof operation?.name === 'string' && TRANSFER_OPS.has(operation.name);
      const creatorActorResult = scrubActor(snapshot.creatorActor);
      const actorResult = scrubActor(snapshot.actor);
      const inputResult = isTransfer && operation ? scrubInput(operation.input) : { value: operation?.input, changed: false };
      const recordChanged = creatorActorResult.changed || actorResult.changed || inputResult.changed;
      const shouldExpire = isTransfer && row.state === 'pending';
      if (!recordChanged && !shouldExpire) continue;
      const nextSnapshot: View = { ...snapshot };
      if (creatorActorResult.changed && creatorActorResult.value !== undefined) nextSnapshot.creatorActor = creatorActorResult.value;
      if (actorResult.changed && actorResult.value !== undefined) nextSnapshot.actor = actorResult.value;
      if (inputResult.changed && operation && inputResult.value !== undefined)
        nextSnapshot.operation = { ...operation, input: inputResult.value };
      const sealed = recordChanged ? await vault.encrypt(nextSnapshot, context) : row.operation_record;
      if (shouldExpire) {
        await db.query(
          "UPDATE requests SET operation_record=$2, state='expired', answered_at=COALESCE(answered_at, now()) WHERE id=$1",
          [row.id, sealed],
        );
      } else {
        await db.query('UPDATE requests SET operation_record=$2 WHERE id=$1', [row.id, sealed]);
      }
    }
  }
  await db.query('CLOSE transfers_requests');

  await db.query('DECLARE transfers_operations NO SCROLL CURSOR FOR SELECT id, name, record FROM operations');
  for (;;) {
    const { rows } = await db.query<{ id: string; name: string; record: string }>('FETCH 100 FROM transfers_operations');
    if (!rows.length) break;
    for (const row of rows) {
      const context = 'operation:' + row.id;
      const snapshot = await vault.decrypt<View>(row.record, context);
      const isTransfer = TRANSFER_OPS.has(row.name);
      const actorResult = scrubActor(snapshot.actor);
      const inputResult = isTransfer ? scrubInput(snapshot.input) : { value: snapshot.input, changed: false };
      if (!actorResult.changed && !inputResult.changed) continue;
      const nextSnapshot: View = { ...snapshot };
      if (actorResult.changed && actorResult.value !== undefined) nextSnapshot.actor = actorResult.value;
      if (inputResult.changed && inputResult.value !== undefined) nextSnapshot.input = inputResult.value;
      await db.query('UPDATE operations SET record=$2 WHERE id=$1', [row.id, await vault.encrypt(nextSnapshot, context)]);
    }
  }
  await db.query('CLOSE transfers_operations');

  await db.query('ALTER TABLE requests DROP COLUMN IF EXISTS proposal');
}
