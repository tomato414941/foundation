import type { Actor, Change } from './authorization.js';
import { principal } from './authorization.js';
import type { Queryable } from './database.js';
import type { Resources, ResourceRow } from './resources.js';
import { managedConnectionOf } from './resources.js';
import { SealedItem, carriedBytes, contentLimit, sealedBytes } from '../shared/custody.js';
import type { SealedItemValue } from '../shared/custody.js';
import { canonical } from '../shared/digest.js';
import type { ItemMetadata, JsonValue, PublicEncryptionKey } from '../shared/contracts.js';
import { ItemData } from '../shared/contracts.js';
import { thumbprint } from '../shared/encryption.js';
import { accountValue, keepsFields } from '../shared/connections.js';
import type { ConnectionLabelValues } from '../shared/connections.js';
import { ConnectionFieldError, activeConnectionField, publicConnectionFields } from '../shared/connection-fields.js';
import type { Relations } from './relations.js';
import type { Contents } from './contents.js';
import { fail } from './errors.js';

export interface ProtectedWrite {
  id: string;
  name: string;
  ownerId: string;
  content: SealedItemValue;
  labels?: ConnectionLabelValues;
  version?: number;
}
export interface Recipient { id: string; name: string; publicKey: PublicEncryptionKey }
// What Foundation keeps of an item beside its sealed values. A connection's labels stay with it until a writer gives new
// ones.
function keptData(metadata: ItemMetadata, current: Record<string, JsonValue> | undefined, labels: ConnectionLabelValues | undefined) {
  if (metadata.kind !== 'connection' || metadata.connection.kind !== 'managed') return metadata as Record<string, JsonValue>;
  const before = current?.connection && typeof current.connection === 'object' && !Array.isArray(current.connection)
    ? current.connection.account : undefined;
  return { ...metadata, connection: { ...(typeof before === 'string' ? { account: before } : {}), ...metadata.connection, ...labels } };
}

// What a key protects: Foundation keeps it sealed, and decides who may open it. An item is sealed for exactly those who
// may open it, each by the public key it has; Foundation gives it only to them. Only those it is sealed for can seal it
// again, so whoever lets someone new open an item seals it for them at once, and Foundation lists what is left.
export class Custody {
  constructor(readonly resources: Resources, readonly relations: Relations, readonly contents: Contents) {}

  // What is kept beside the sealed values: an item seals each of its hidden values under its name, and says how large
  // each is. It carries in itself up to the limit; a larger value is kept apart from it, which the save names. An item
  // that holds a connection or is an application carries its one value.
  metadata(content: SealedItemValue): ItemMetadata {
    const metadata = ItemData.safeParse(content.metadata);
    if (!metadata.success) fail(400, 'invalid_metadata', 'Provide only the public metadata for this item.');
    const hidden = metadata.data.values.flatMap(value => value.hidden ? [value] : []);
    const sealed = (name: string) => content.values.find(entry => entry.name === name)?.sealed;
    if (content.values.length !== hidden.length || hidden.some(value => {
      const entry = sealed(value.name);
      return !entry || 'ciphertext' in entry && sealedBytes(entry) !== value.bytes;
    })) fail(400, 'invalid_content', 'Seal each hidden value of the item under its name.');
    if (carriedBytes(content.values) > contentLimit)
      fail(413, 'content_limit', 'An item carries up to ' + contentLimit + ' bytes. Keep a larger value apart from it.');
    if ((metadata.data.kind === 'application' || (metadata.data.kind === 'connection' && metadata.data.connection.kind === 'managed')) &&
      content.values.some(entry => 'content' in entry.sealed))
      fail(400, 'invalid_content', 'Keep what a service gave in its item.');
    return metadata.data;
  }
  // The contents the item's values keep apart, each with the size the item gives.
  private apart(content: SealedItemValue, metadata: ItemMetadata) {
    return content.values.flatMap(entry => 'content' in entry.sealed ? [{ ...entry.sealed.content,
      bytes: metadata.values.flatMap(value => value.hidden && value.name === entry.name ? [value.bytes] : [])[0]! }] : []);
  }
  // Values entered for a method are the method's fields: secret ones stay hidden, visible ones stay shown and valid,
  // and every active required field without a default is present.
  private entered(metadata: ItemMetadata) {
    if (metadata.kind !== 'connection' || metadata.connection.kind !== 'entered') return;
    const method = this.resources.connectionMethod?.(metadata.connection.methodId);
    if (!method || !keepsFields(method)) fail(400, 'wrong_method', 'Name a method that takes the values entered for it.');
    const fields = method.config.fields, hasAccount = method.kind === 'token' && Boolean(method.config.account);
    const shown: Record<string, string> = {};
    for (const value of metadata.values) {
      const field = fields.find(entry => entry.name === value.name);
      if (!field) {
        if (hasAccount && value.name === accountValue && !value.hidden && value.text.length > 0) continue;
        fail(400, 'invalid_metadata', 'Keep only the fields declared by this method.');
      }
      if (field.secret !== false && !value.hidden) fail(400, 'invalid_metadata', 'Keep the secret fields of the method as hidden values.');
      if (field.secret === false && value.hidden) fail(400, 'invalid_metadata', 'Keep the visible fields of the method as shown values.');
      if (!value.hidden) shown[value.name] = value.text;
    }
    try { publicConnectionFields(fields, shown); }
    catch (error) { if (error instanceof ConnectionFieldError) fail(400, error.code, error.message); throw error; }
    const effective: Record<string, string> = { ...shown };
    for (const field of fields) if (effective[field.name] === undefined && field.defaultValue !== undefined)
      effective[field.name] = field.defaultValue;
    for (const field of fields) {
      if (!activeConnectionField(field, effective)) {
        if (metadata.values.some(value => value.name === field.name))
          fail(400, 'invalid_metadata', 'Remove fields that do not apply to the chosen service settings.');
        continue;
      }
      if (field.required === false || field.defaultValue !== undefined) continue;
      const value = metadata.values.find(entry => entry.name === field.name);
      if (!value || (value.hidden ? value.bytes === 0 : value.text.length === 0))
        fail(400, 'missing_field', 'Complete the required service fields.');
    }
  }
  // A managed connection references the application it was made with.
  private async references(actor: Actor, id: string, metadata: ItemMetadata, connection: Queryable) {
    const appId = metadata.kind === 'connection' && metadata.connection.kind === 'managed' ? metadata.connection.appId : null;
    if (appId) {
      const row = await this.resources.get(appId, connection);
      if (row.kind !== 'item' || row.data.kind !== 'application')
        fail(400, 'wrong_kind', 'Choose a matching connection application.');
      await this.resources.authorization.requireResource(actor, row, 'reveal', connection);
    }
    await this.resources.references(id, appId ? [appId] : [], connection);
  }
  private async replacePending(previous: SealedItemValue, next: SealedItemValue, id: string, connection: Queryable) {
    const pending = await this.resources.db.one<{ id: string; state: string }>(
      "SELECT id,state FROM connection_operations WHERE resource_id=$1 AND state IN ('prepared','in_flight','uncertain')",
      [id], connection);
    if (!pending) return;
    // A fresh, owner-approved authorization supersedes an ambiguous old token generation. Sealing the existing
    // generation again waits for its update.
    const nextMeta = ItemData.parse(next.metadata), prevMeta = ItemData.parse(previous.metadata);
    const nextGen = nextMeta.kind === 'connection' && nextMeta.connection.kind === 'managed' ? nextMeta.connection.generation : undefined;
    const prevGen = prevMeta.kind === 'connection' && prevMeta.connection.kind === 'managed' ? prevMeta.connection.generation : undefined;
    if (pending.state !== 'uncertain' || nextGen === prevGen)
      fail(409, 'connection_busy', 'Resolve the current token update or approve a new connection before changing it.');
    await connection.query("UPDATE connection_operations SET state='aborted',updated_at=now() WHERE id=$1", [pending.id]);
  }

  async get(id: string, connection: Queryable = this.resources.db.pool): Promise<SealedItemValue> {
    const row = await this.resources.db.one<{ content: unknown }>(
      'SELECT content FROM resource_custody WHERE resource_id=$1', [id], connection,
    );
    if (!row) fail(409, 'custody_required', 'Seal this item for those who may open it.');
    return SealedItem.parse(row.content);
  }

  // Principals with a key to seal for, among those given.
  async keyed(ids: string[], connection: Queryable = this.resources.db.pool): Promise<Recipient[]> {
    const rows = await this.resources.db.all<{ id: string; name: string; public_key: PublicEncryptionKey }>(
      'SELECT id,name,public_key FROM principals WHERE id=ANY($1::uuid[]) AND public_key IS NOT NULL ORDER BY id', [ids], connection);
    return rows.map(row => ({ id: row.id, name: row.name, publicKey: row.public_key }));
  }
  // Whom an item is sealed for: everyone who may open it, as the lines stand or as a change would leave them.
  async recipients(item: Pick<ResourceRow, 'id' | 'owner_id' | 'kind'>, connection: Queryable = this.resources.db.pool, change?: Change) {
    return this.keyed(await this.resources.authorization.holders(item, 'reveal', connection, change), connection);
  }
  // Whom a new item of the owner's is sealed for, and an item passed to it: whoever uses what the owner holds.
  async ownerRecipients(ownerId: string, connection: Queryable = this.resources.db.pool) {
    return this.resources.recipients(ownerId, connection);
  }
  // Whether every sealed part of the content is sealed for exactly these recipients, each by the key it has now.
  async sealedFor(content: SealedItemValue, recipients: Recipient[]) {
    const expected = (await Promise.all(recipients.map(recipient => thumbprint(recipient.publicKey)))).sort().join();
    return content.values.every(value => value.sealed.recipients.map(recipient => recipient.header.kid).sort().join() === expected);
  }
  async requireSealedFor(content: SealedItemValue, recipients: Recipient[]) {
    if (!await this.sealedFor(content, recipients))
      fail(409, 'recipients_changed', 'Seal this item for everyone who may open it now, as its recipients list them.');
  }
  // Ensures a transfer or re-key only re-wraps encryption keys without altering metadata, names, or ciphertext.
  requireEnvelopeOnly(previous: SealedItemValue, next: SealedItemValue) {
    if (canonical(previous.metadata) !== canonical(next.metadata) || previous.values.length !== next.values.length)
      fail(400, 'content_changed', 'Transfer may only re-wrap encryption keys.');
    for (let index = 0; index < previous.values.length; index++) {
      const prev = previous.values[index]!, curr = next.values[index]!;
      if (prev.name !== curr.name)
        fail(400, 'content_changed', 'Transfer may only re-wrap encryption keys.');
      const a = prev.sealed, b = curr.sealed;
      if ('ciphertext' in a && 'ciphertext' in b) {
        if (a.protected !== b.protected || a.iv !== b.iv || a.ciphertext !== b.ciphertext || a.tag !== b.tag || (a.aad ?? null) !== (b.aad ?? null))
          fail(400, 'content_changed', 'Transfer may only re-wrap encryption keys.');
      } else if ('content' in a && 'content' in b) {
        if (a.iv !== b.iv || a.content.id !== b.content.id || a.content.segments !== b.content.segments)
          fail(400, 'content_changed', 'Transfer may only re-wrap encryption keys.');
      } else {
        fail(400, 'content_changed', 'Transfer may only re-wrap encryption keys.');
      }
    }
  }
  // Checks whether an item can be transferred to `to` (both at proposal time and at finalization).
  async checkTransferEligibility(current: ResourceRow, to: string, recipients: Recipient[], connection: Queryable,
    options: { crossParty?: boolean } = {}) {
    if (to === current.owner_id)
      fail(400, 'same_owner', 'This item already belongs to that principal.');
    if (!recipients.length)
      fail(409, 'encryption_key_required', 'The new owner needs an encryption key before receiving this item.');
    const managed = managedConnectionOf(current);
    if (managed) {
      if (options.crossParty)
        fail(400, 'managed_connection_transfer_forbidden', 'Managed connections cannot be transferred to another owner.');
      if (managed.state !== 'ready')
        fail(409, 'reconnect_required', 'Reconnect this service before transferring the connection.');
      const pending = await this.resources.db.one<{ id: string }>(
        "SELECT id FROM connection_operations WHERE resource_id=$1 AND state IN ('prepared','in_flight','uncertain')",
        [current.id], connection);
      if (pending)
        fail(409, 'connection_busy', 'Resolve the current token update before transferring this connection.');
      if (typeof managed.appId === 'string' && managed.appId) {
        const appRow = await this.resources.get(managed.appId, connection);
        const appContent = await this.get(managed.appId, connection);
        const appKids = new Set(appContent.values.flatMap(value => value.sealed.recipients.map(r => r.header.kid)));
        for (const recipient of recipients) {
          const canReveal = await this.resources.authorization.holds(recipient.id, appRow, 'reveal', connection);
          const kid = await thumbprint(recipient.publicKey);
          if (!canReveal || !appKids.has(kid))
            fail(409, 'application_access_required', 'Destination holders must have access to the connection application.');
        }
      }
    }
    if (current.data.kind === 'application') {
      const referencing = await this.resources.db.all<ResourceRow>(
        `SELECT r.* FROM resource_references ref JOIN resources r ON r.id=ref.resource_id WHERE ref.referenced_id=$1`,
        [current.id], connection);
      if (referencing.length) {
        const newUsers = new Set(await this.resources.authorization.holders(principal(to), 'use', connection));
        for (const conn of referencing) {
          const revealers = await this.resources.authorization.holders(conn, 'reveal', connection);
          if (revealers.some(id => !newUsers.has(id)))
            fail(409, 'in_use', 'This application is used by a connection whose holders would lose access.');
        }
      }
    }
  }

  // Items someone may open that are not sealed for them yet, with keys they have now, which this principal opens and
  // so can seal again. Only those an item is sealed for can seal it, so Foundation lists them; each is sealed on its own.
  async pending(actor: Actor, principalId: string) {
    if (actor.id !== principalId) fail(403, 'forbidden', 'Sign in as this principal to seal its items.');
    const own = (await this.keyed([principalId]))[0];
    if (!own) return [];
    const mine = await thumbprint(own.publicKey);
    const items: Array<{ id: string }> = [];
    const ids = await this.resources.authorization.find(principalId, 'item', 'reveal');
    // The keys each hidden value is sealed for.
    const rows = await this.resources.db.all<{ id: string; owner_id: string; kind: 'item'; parts: string[][] }>(
      `SELECT r.id,r.owner_id,r.kind,
         (SELECT coalesce(jsonb_agg((SELECT jsonb_agg(x->'header'->'kid') FROM jsonb_array_elements(part->'recipients') x)),'[]')
          FROM jsonb_array_elements(jsonb_path_query_array(c.content,'$.values[*].sealed')) part) parts
       FROM resources r JOIN resource_custody c ON c.resource_id=r.id WHERE r.id=ANY($1::uuid[]) ORDER BY r.id`, [ids]);
    for (const row of rows) {
      if (!row.parts.length || !row.parts.every(kids => kids.includes(mine))) continue;
      const expected = await Promise.all((await this.recipients(row)).map(recipient => thumbprint(recipient.publicKey)));
      if (row.parts.some(kids => expected.some(id => !kids.includes(id)))) items.push({ id: row.id });
    }
    return items.sort((a, b) => a.id.localeCompare(b.id));
  }

  // The item as sealed, for one who may open it. It goes to them even before it is sealed for their key, to tell them so.
  async read(actor: Actor, id: string) {
    await this.resources.authorization.active(actor);
    const row = await this.resources.get(id);
    if (!await this.resources.authorization.can(actor, row, 'reveal'))
      fail(403, 'forbidden', 'This identity may not open this item.');
    return { content: await this.get(id), version: row.version };
  }

  // A change that decides who may open the item once it is made names them, for the item it carries.
  async put(actor: Actor, input: ProtectedWrite, transaction?: Queryable, recipients?: Recipient[]) {
    return this.write(actor, input, transaction, undefined, recipients);
  }

  async transfer(actor: Actor, to: string, input: ProtectedWrite & { version: number },
    options: { transaction?: Queryable; transferId?: string; acceptedBy?: string } = {}) {
    if (input.ownerId !== to) fail(400, 'wrong_content', 'Seal the item for the new owner specified by to.');
    return this.write(actor, input, options.transaction, { to, transferId: options.transferId, acceptedBy: options.acceptedBy });
  }

  private async write(actor: Actor, input: ProtectedWrite, transaction?: Queryable,
    transfer?: { to: string; transferId?: string; acceptedBy?: string }, given?: Recipient[]) {
    const to = transfer?.to;
    const { id } = input, content = SealedItem.parse(input.content), metadata = this.metadata(content);
    const persist = async (connection: Queryable) => {
      await connection.query('SELECT pg_advisory_xact_lock(736023743)');
      const current = await this.resources.db.one<ResourceRow>('SELECT * FROM resources WHERE id=$1 FOR UPDATE', [id], connection);
      if (to && !current) fail(404, 'not_found', 'The item to transfer no longer exists.');
      let recipients: Recipient[];
      if (current) {
        // What an item is to a service is decided when it is made. One that reaches a service goes on reaching one:
        // whether it keeps what was entered for its method or the tokens Foundation keeps follows the method.
        if (current.kind !== 'item' || current.data.kind !== metadata.kind)
          fail(400, 'wrong_resource', 'Keep an item as the connection, the application or the values it was made as.');
        await this.resources.authorization.requireResource(actor, current, to ? 'transfer' : 'update', connection);
        if (!to && current.owner_id !== input.ownerId)
          fail(409, 'transfer_required', 'Use POST /api/resources/' + current.id + '/transfer to change the owner.');
        if (to) {
          await this.resources.principals.get(to, connection);
          if (!transfer.transferId && !await this.resources.authorization.holds(actor.id, principal(to), 'stands', connection))
            fail(403, 'forbidden', 'Use a transfer proposal to transfer an item to another owner.');
        }
        if (current.version !== input.version) fail(409, 'changed', 'This item changed. Reload it before saving.');
        const previous = await this.resources.db.one('SELECT 1 FROM resource_custody WHERE resource_id=$1', [id], connection)
          ? await this.get(id, connection) : undefined;
        if (previous) {
          if (content.revision !== previous.revision + 1) fail(409, 'changed', 'Seal the next revision of this item.');
          if (to) this.requireEnvelopeOnly(previous, content);
          await this.replacePending(previous, content, id, connection);
        } else if (content.revision !== 1) fail(400, 'invalid_revision', 'Begin a sealed item at revision one.');
        // An item passed on keeps no lines to it: whoever uses what the new owner holds opens it.
        recipients = to ? await this.ownerRecipients(to, connection) : await this.recipients(current, connection);
        if (to)
          await this.checkTransferEligibility(current, to, recipients, connection, { crossParty: Boolean(transfer.transferId) });
      } else {
        if (!(await this.resources.authorization.canCreate(actor, input.ownerId, 'item', connection)))
          fail(403, 'forbidden', 'You cannot create this item for this principal.');
        if (content.revision !== 1) fail(400, 'invalid_revision', 'Begin a sealed item at revision one.');
        recipients = await this.ownerRecipients(input.ownerId, connection);
      }
      this.entered(metadata);
      await this.requireSealedFor(content, given ?? recipients);
      const data = keptData(metadata, current?.data, input.labels);
      let row: ResourceRow;
      if (current) {
        row = await this.resources.update(current, { name: input.name, data }, connection);
        if (to && current.owner_id !== to) {
          row = (await this.resources.db.one<ResourceRow>('UPDATE resources SET owner_id=$2 WHERE id=$1 RETURNING *', [id, to], connection))!;
          await connection.query('DELETE FROM relations WHERE resource_id=$1', [id]);
        }
      } else row = await this.resources.insert(input.ownerId, 'item', input.name, data, { id }, connection);
      await connection.query(
        'INSERT INTO resource_custody(resource_id,content) VALUES($1,$2) ON CONFLICT(resource_id) DO UPDATE SET content=EXCLUDED.content',
        [id, JSON.stringify(content)],
      );
      await this.contents.keep(actor, id, this.apart(content, metadata), connection);
      if (to && current && current.owner_id !== to)
        await this.contents.releaseReplacements(id, connection);
      await this.references(actor, id, metadata, connection);
      await this.resources.audit.record(row.owner_id, actor.id, 'resource.protect', id, { revision: content.revision }, connection);
      if (to && current && current.owner_id !== to) {
        const meta: Record<string, string> = {
          ...(transfer.transferId ? { transferId: transfer.transferId } : {}),
          ...(transfer.acceptedBy ? { acceptedBy: transfer.acceptedBy } : {}),
        };
        await this.resources.audit.record(to, actor.id, 'resource.receive', id, { from: current.owner_id, ...meta }, connection);
        await this.resources.audit.record(current.owner_id, actor.id, 'resource.transfer', id, { to, ...meta }, connection);
      }
      return row;
    };
    return transaction ? persist(transaction) : this.resources.db.transaction(persist);
  }
}
