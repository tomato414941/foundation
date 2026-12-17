import type { Queryable } from './database.js';
import type { Actor, Change } from './authorization.js';
import type { ResourceRow } from './resources.js';
import type { Custody } from './custody.js';
import type { SealedItemValue } from '../shared/custody.js';
import { fail } from './errors.js';

export type KeyUpdates = Record<string, { version: number; content: SealedItemValue }>;

// Passing a principal to a new owner seals what it holds, and what is held below it, for whoever may then open it, all
// at once with the transfer. Lines to members and delegates take effect at once instead, and whoever draws one seals the
// items for them right after.
export class KeySharing {
  constructor(readonly custody: Custody) {}
  async plan(actor: Actor, target: string, owner: string, connection: Queryable = this.custody.resources.db.pool) {
    const { resources } = this.custody;
    const owned = (await resources.db.all<{ id: string }>(
      `WITH RECURSIVE owned(id) AS (
         SELECT $1::uuid
         UNION ALL
         SELECT p.id FROM principals p JOIN owned o ON p.owner_id = o.id
       )
       SELECT id FROM owned`,
      [target], connection)).map(row => row.id);
    const change: Change = { owners: { [target]: owner } };
    const rows = await resources.db.all<Pick<ResourceRow, 'id' | 'owner_id' | 'kind' | 'name' | 'version'>>(
      `SELECT r.id,r.owner_id,r.kind,r.name,r.version FROM resources r JOIN resource_custody c ON c.resource_id=r.id
       WHERE r.owner_id=ANY($1::uuid[]) ORDER BY r.id`,
      [owned], connection);
    const items = [];
    for (const row of rows) {
      const recipients = await this.custody.recipients(row, connection, change);
      if (!recipients.length) fail(409, 'encryption_key_required', 'The owner or remaining members need encryption keys.');
      if (await this.custody.sealedFor(await this.custody.get(row.id, connection), recipients)) continue;
      await resources.authorization.requireResource(actor, row, 'reveal', connection);
      await resources.authorization.requireResource(actor, row, 'update', connection);
      items.push({ id: row.id, name: row.name, version: row.version, recipients });
    }
    return { items, next: null };
  }
  async apply(actor: Actor, target: string, owner: string, updates: KeyUpdates, connection: Queryable) {
    const plan = await this.plan(actor, target, owner, connection);
    const expected = new Set(plan.items.map(item => item.id));
    for (const id of Object.keys(updates)) {
      if (!expected.has(id))
        fail(400, 'unexpected_content', 'Provide key updates only for the items affected by this transfer.');
    }
    for (const item of plan.items) {
      const update = updates[item.id];
      if (!update) fail(409, 'rekey_required', 'Seal the protected items for their new owners and members.');
      const row = await this.custody.resources.get(item.id, connection);
      const previous = await this.custody.get(item.id, connection);
      if (update.version !== item.version)
        fail(409, 'changed', 'Use the current recipient plan before changing access.');
      this.custody.requireEnvelopeOnly(previous, update.content);
      await this.custody.put(actor, { id: row.id, name: item.name, ownerId: row.owner_id, content: update.content,
        version: update.version }, connection, item.recipients);
    }
  }
}
