import { z } from 'zod';
import type { JWK } from 'jose';
import { ApplicationMetadata, CatalogMethod, ConnectionMetadata, Id, ItemData, Recipient, Resource, TransferView,
  applicationValue, connectionValue, listOf } from './contracts.js';
import type { ItemMetadata, MethodDescription, PublicEncryptionKey, ResourceView, TransferCreateInput,
  TransferRecordView } from './contracts.js';
import { catalogDefinition } from './connection-methods.js';
import { AppMaterial, fieldConnection, fieldValues, openConnection } from './connections.js';
import type { ConnectionState } from './connections.js';
import type { ConnectionLabels } from './connections.js';
import { contentLimit, keptValue, openPieces, openValue, resealItem, sealValues, sealedFor, segmentsFor } from './custody.js';
import type { SealedItemValue, SegmentReader, ValueSealing } from './custody.js';
import { KeySharingItem, ProtectedRead, Reprotection, TransferCompleteResult, TransferRecipients } from './protocol.js';
import type { ProtectedWrite } from './protocol.js';
import { base64url, decode, encode, encryptSegment, newContentKey, segmentBytes } from './encryption.js';

export interface JsonApi {
  json<T = unknown>(path: string, options?: { method?: string; body?: unknown; signal?: AbortSignal }, schema?: z.ZodType<T>): Promise<T>;
  // The bytes at a path, and bytes put at one: a value kept apart from its item is read and put a segment at a time.
  bytes(path: string): Promise<Uint8Array>;
  put(path: string, body: Uint8Array): Promise<void>;
}
export class ClientFailure extends Error {
  constructor(readonly code: string, message: string) { super(message); }
}
// The key this device opens what is sealed for its principal with.
export interface DeviceKeys { publicKey: PublicEncryptionKey; privateKey: JWK | CryptoKey }
// Where a value is saved: an item there is, or a new one of the owner's.
export interface ItemTarget { id: string; ownerId: string }
type Saved = { content: SealedItemValue; version: number };
// A value to save in an item: text anyone who sees the item reads; content to seal for those who may open it, given as
// bytes or, when it may be large, as a blob read a segment at a time; or a hidden value of the item's last revision,
// under the name it had there, kept as it is sealed.
export type ItemValueInput = { name: string; hidden: false; text: string } | { name: string; hidden: true; bytes: Uint8Array | Blob }
  | { name: string; hidden: true; kept: string };
const sizeOf = (bytes: Uint8Array | Blob) => bytes instanceof Blob ? bytes.size : bytes.byteLength;
const transient = (error: unknown) => !(error && typeof error === 'object' && 'status' in error && typeof error.status === 'number' &&
  error.status >= 400 && error.status < 500 && error.status !== 429);
const errorIs = (error: unknown, ...codes: Array<string | number>) => !!error && typeof error === 'object' &&
  (('code' in error && codes.includes(String(error.code))) || ('status' in error && codes.includes(Number(error.status))));
// Proposes a cross-party transfer without sending any sealed ciphertext.
export async function proposeTransfer(api: JsonApi, input: TransferCreateInput): Promise<TransferRecordView> {
  return api.json('/api/transfers', { method: 'POST', body: input }, TransferView);
}
// What is kept beside an item's sealed values: each value, a hidden one by its size, and the connection it holds or the
// application it is.
function itemMetadata(values: Array<{ name: string; hidden: false; text: string } | { name: string; hidden: true; bytes: number }>,
  kept: { method?: string; connection?: z.infer<typeof ConnectionMetadata>; application?: z.infer<typeof ApplicationMetadata> }): ItemMetadata {
  if ([kept.connection, kept.method, kept.application].filter(Boolean).length > 1)
    throw new ClientFailure('invalid_item', 'An item holds values, a connection, or an application.');
  if (kept.connection) return ItemData.parse({ kind: 'connection', values, connection: kept.connection });
  if (kept.method) return ItemData.parse({ kind: 'connection', values, connection: { kind: 'entered', methodId: kept.method } });
  if (kept.application) return ItemData.parse({ kind: 'application', values, application: kept.application });
  return ItemData.parse({ kind: 'values', values });
}
// Opens and seals what its principal keeps. Foundation decides who may open an item: the device seals each value for
// everyone it lists, each by the key it has now.
export class CustodyClient {
  constructor(readonly api: JsonApi, readonly origin: string, readonly principalId: string, readonly keys: DeviceKeys) {}
  // Where the segments of values kept apart from their items are read.
  get segments(): SegmentReader {
    return { segment: (id, index) => this.api.bytes('/api/contents/' + Id.parse(id) + '/segments/' + index) };
  }

  // The item as sealed, and whether it is sealed for this device's key.
  async latest(id: string): Promise<Saved & { opens: boolean }> {
    const item = await this.api.json('/api/resources/' + Id.parse(id) + '/custody', {}, ProtectedRead);
    return { ...item, opens: await sealedFor(item.content, this.keys.publicKey) };
  }
  async read(id: string): Promise<Saved> {
    const { opens, ...item } = await this.latest(id);
    if (!opens) throw new ClientFailure('not_sealed_for_key', 'This item is not sealed for the current key of this identity yet. ' +
      'Ask someone who can open it to seal it again, or enter its value again.');
    return item;
  }
  // One hidden value of an item, opened on its own.
  value(content: SealedItemValue, name: string) {
    return openValue(content, name, this.keys.privateKey, this.keys.publicKey, this.segments);
  }
  // One hidden value of an item, opened a piece at a time, for one that may be larger than fits in memory.
  pieces(content: SealedItemValue, name: string) {
    return openPieces(content, name, this.keys.privateKey, this.keys.publicKey, this.segments);
  }
  // The values of an item as they are saved again: shown ones as they are read, hidden ones opened.
  async values(content: SealedItemValue) {
    const values: Array<{ name: string; hidden: false; text: string } | { name: string; hidden: true; bytes: Uint8Array }> = [];
    for (const value of ItemData.parse(content.metadata).values)
      values.push(value.hidden ? { name: value.name, hidden: true, bytes: await this.value(content, value.name) } : value);
    return values;
  }
  // The value of an item a command or a person asks for: the one named, or the only one it has.
  private chosen(content: SealedItemValue, name?: string) {
    const { values } = ItemData.parse(content.metadata);
    const value = name === undefined ? (values.length === 1 ? values[0] : undefined) : values.find(entry => entry.name === name);
    if (!value) throw new ClientFailure('value_required', 'Choose one of the values of this item: ' +
      values.map(entry => entry.name).join(', ') + '.');
    return value;
  }
  async itemValue(content: SealedItemValue, name?: string) {
    const value = this.chosen(content, name);
    return value.hidden ? { hidden: true, bytes: await this.value(content, value.name) } : { hidden: false, bytes: encode(value.text) };
  }
  // The same, a piece at a time, for one that may be larger than fits in memory.
  itemPieces(content: SealedItemValue, name?: string): AsyncIterable<Uint8Array> {
    const value = this.chosen(content, name);
    return value.hidden ? this.pieces(content, value.name) : (async function* () { yield encode(value.text); })();
  }
  // A connection as its holder reads it to use or change it, with its method as the method now is: what was entered
  // for the method, from the item's values, or the tokens Foundation keeps for it, from its one hidden value.
  async opened(content: SealedItemValue, method: MethodDescription): Promise<ConnectionState> {
    const kept = ItemData.parse(content.metadata);
    if (kept.kind !== 'connection' || kept.connection.kind !== 'entered')
      return openConnection(await this.value(content, connectionValue), content.metadata, method);
    const values = [];
    for (const value of await this.values(content))
      values.push({ name: value.name, text: value.hidden ? decode(value.bytes) : value.text });
    return fieldConnection(kept.connection.methodId, method, values);
  }
  async connection(id: string) {
    const { content } = await this.read(id);
    const method = catalogDefinition(await this.api.json('/api/connections/' + Id.parse(id) + '/method', {}, CatalogMethod));
    return this.opened(content, method);
  }
  // An application's credentials, opened.
  async application(content: SealedItemValue) {
    return AppMaterial.parse(JSON.parse(decode(await this.value(content, applicationValue))));
  }
  // Everyone a value is sealed for: who may open the item, or a new item of the owner's.
  async recipients(target: ItemTarget, existing: boolean) {
    return (await this.api.json(existing ? '/api/resources/' + Id.parse(target.id) + '/recipients'
      : '/api/principals/' + Id.parse(target.ownerId) + '/recipients', {}, listOf(Recipient))).items;
  }
  // The same content as its next revision, sealed for these recipients.
  reseal(content: SealedItemValue, recipients: Array<{ publicKey: PublicEncryptionKey }>) {
    return resealItem(content, this.keys, recipients, content.revision + 1);
  }
  // Seals a connection's tokens, as the next revision of the item that holds it, for everyone who may open it now.
  async sealConnection(id: string, bytes: Uint8Array, revision: number, connection: z.infer<typeof ConnectionMetadata>) {
    const recipients = (await this.api.json('/api/resources/' + Id.parse(id) + '/recipients', {}, listOf(Recipient))).items;
    return sealValues([{ name: connectionValue, bytes }], recipients, revision,
      itemMetadata([{ name: connectionValue, hidden: true, bytes: bytes.byteLength }], { connection }));
  }
  // Saves an item with these values. A shown one is kept as it is read. A hidden one given now is sealed: the item
  // carries such values while what it carries stays within its limit, and keeps the largest apart from it beyond that.
  // A hidden one kept stays as it is sealed, its content key wrapped again. An item that holds a connection or is an
  // application says so beside its one hidden value, and one whose values were entered for a method names the method.
  async saveItem(target: ItemTarget, name: string, values: ItemValueInput[], options: { previous?: Saved; method?: string;
    connection?: z.infer<typeof ConnectionMetadata>; application?: z.infer<typeof ApplicationMetadata>;
    labels?: z.infer<typeof ConnectionLabels>;
    commit?: (write: z.infer<typeof ProtectedWrite>) => Promise<ResourceView> } = {}) {
    const { previous } = options, sealings: ValueSealing[] = [], sizes = new Map<string, number>();
    let carried = 0;
    for (const value of values) {
      if (!value.hidden || !('kept' in value)) continue;
      const before = previous && ItemData.parse(previous.content.metadata).values.find(entry => entry.name === value.kept);
      if (!previous || !before?.hidden) throw new ClientFailure('value_required', 'Enter the value named ' + value.name + '.');
      if (!await sealedFor(previous.content, this.keys.publicKey)) throw new ClientFailure('not_sealed_for_key',
        'This item is not sealed for the current key of this identity yet. Enter its hidden values again.');
      const held = await keptValue(previous.content, value.kept, this.keys);
      sealings.push({ name: value.name, ...held });
      sizes.set(value.name, before.bytes);
      if ('ciphertext' in held.sealed) carried += before.bytes;
    }
    const given = values.flatMap(value => value.hidden && 'bytes' in value ? [value] : [])
      .sort((a, b) => sizeOf(b.bytes) - sizeOf(a.bytes));
    const uploads: string[] = [];
    let rest = given.reduce((total, value) => total + sizeOf(value.bytes), 0);
    try {
      for (const value of given) {
        const size = sizeOf(value.bytes);
        sizes.set(value.name, size);
        if (carried + rest > contentLimit) {
          const old = previous?.content.values.find(entry => entry.name === value.name)?.sealed;
          const retained = values.some(entry => 'kept' in entry && entry.kept === value.name);
          const replaces = !retained && old && 'content' in old ? old.content.id : undefined;
          sealings.push({ name: value.name, ...await this.keepApart(value.bytes, uploads, replaces) });
        } else {
          sealings.push({ name: value.name, bytes: value.bytes instanceof Blob ? new Uint8Array(await value.bytes.arrayBuffer()) : value.bytes });
          carried += size;
        }
        rest -= size;
      }
      const metadata = itemMetadata(values.map(value => value.hidden ? { name: value.name, hidden: true, bytes: sizes.get(value.name)! } : value),
        options);
      return await this.write(target, name, recipients => sealValues(sealings, recipients, (previous?.content.revision ?? 0) + 1, metadata),
        options);
    } catch (error) {
      await Promise.allSettled(uploads.map(id => this.api.json('/api/contents/' + id, { method: 'DELETE' })));
      throw error;
    }
  }
  // Keeps content too large for its item apart from it: encrypted here a segment at a time, under a content key of its
  // own, and put in order for the item to name. A segment whose put fails on the way is put again.
  private async keepApart(source: Uint8Array | Blob, uploads: string[], replaces?: string) {
    const size = sizeOf(source), segments = segmentsFor(size), key = await newContentKey(), iv = crypto.getRandomValues(new Uint8Array(12));
    const { id } = await this.api.json('/api/contents', { method: 'POST', body: replaces ? { replaces } : {} }, z.object({ id: Id }));
    uploads.push(id);
    for (let index = 0; index < segments; index++) {
      const start = index * segmentBytes, end = Math.min(size, start + segmentBytes);
      const plain = source instanceof Blob ? new Uint8Array(await source.slice(start, end).arrayBuffer()) : source.subarray(start, end);
      const segment = await encryptSegment(key, iv, index, index === segments - 1, plain);
      for (let attempt = 1; ; attempt++) {
        try {
          await this.api.put('/api/contents/' + id + '/segments/' + index, segment);
          break;
        } catch (error) {
          if (attempt >= 3 || !transient(error)) throw error;
        }
      }
    }
    return { key, sealed: { iv: base64url(iv), content: { id, segments } } };
  }
  // Saves the item that holds a connection: its tokens are the item's one hidden value.
  saveConnection(target: ItemTarget, name: string, bytes: Uint8Array, connection: z.infer<typeof ConnectionMetadata>,
    options: { previous?: Saved; labels?: z.infer<typeof ConnectionLabels>;
      commit?: (write: z.infer<typeof ProtectedWrite>) => Promise<ResourceView> } = {}) {
    return this.saveItem(target, name, [{ name: connectionValue, hidden: true, bytes }], { ...options, connection });
  }
  // Saves what was entered for a method that keeps fields, as the values of an item that names the method.
  saveFields(target: ItemTarget, name: string, state: ConnectionState,
    options: { previous?: Saved; commit?: (write: z.infer<typeof ProtectedWrite>) => Promise<ResourceView> } = {}) {
    return this.saveItem(target, name, fieldValues(state), { ...options, method: state.methodId });
  }
  // Saves the item that is an application: its credentials are the item's one hidden value.
  saveApplication(target: ItemTarget, name: string, bytes: Uint8Array, application: z.infer<typeof ApplicationMetadata>,
    options: { previous?: Saved; commit?: (write: z.infer<typeof ProtectedWrite>) => Promise<ResourceView> } = {}) {
    return this.saveItem(target, name, [{ name: applicationValue, hidden: true, bytes }], { ...options, application });
  }
  private async write(target: ItemTarget, name: string, sealed: (recipients: z.infer<typeof Recipient>[]) => Promise<SealedItemValue>,
    options: { labels?: z.infer<typeof ConnectionLabels>; previous?: Saved;
      commit?: (write: z.infer<typeof ProtectedWrite>) => Promise<ResourceView> }) {
    const { previous } = options;
    for (let attempt = 1; ; attempt++) {
      const content = await sealed(await this.recipients(target, !!previous));
      const write = { id: target.id, name, ownerId: target.ownerId, content,
        ...(options.labels ? { labels: options.labels } : {}), ...(previous ? { version: previous.version } : {}) };
      try {
        return options.commit ? await options.commit(write)
          : await this.api.json('/api/resources/' + Id.parse(target.id) + '/custody', { method: 'PUT', body: write }, Resource);
      } catch (error) {
        // Someone was let in or out while it was sealed: it is sealed again for those who may open it now.
        if (attempt < 3 && errorIs(error, 'recipients_changed')) continue;
        throw error;
      }
    }
  }
  // Transfers an item immediately between principals controlled by this actor.
  async transferItemSameController(resource: ResourceView, to: string) {
    Id.parse(to);
    const path = '/api/resources/' + Id.parse(resource.id) + '/transfer';
    const previous = await this.read(resource.id);
    if (previous.version !== resource.version)
      throw new ClientFailure('changed', 'This item changed. Reload it before transferring it.');
    for (let attempt = 1; ; attempt++) {
      const recipients = (await this.api.json('/api/principals/' + encodeURIComponent(to) + '/recipients', {}, listOf(Recipient))).items;
      const content = await this.reseal(previous.content, recipients);
      try {
        return await this.api.json(path, { method: 'POST', body: { to, content, version: previous.version } }, Resource);
      } catch (error) {
        if (attempt < 3 && errorIs(error, 'recipients_changed')) continue;
        throw error;
      }
    }
  }
  // Completes an accepted cross-party transfer by fetching post-transfer recipients, re-sealing on device, and finalizing.
  async completeTransfer(transfer: TransferRecordView) {
    const id = Id.parse(transfer.id);
    for (let attempt = 1; ; attempt++) {
      const plan = await this.api.json('/api/transfers/' + id + '/recipients', {}, TransferRecipients);
      const body = plan.kind === 'item'
        ? await (async () => {
          const current = await this.read(transfer.target.id);
          return { kind: 'item' as const, version: current.version, content: await this.reseal(current.content, plan.recipients) };
        })()
        : { kind: 'principal' as const, contents: await this.sharing(plan.items) };
      try {
        return await this.api.json('/api/transfers/' + id + '/complete', { method: 'POST', body }, TransferCompleteResult);
      } catch (error) {
        if (attempt < 3 && errorIs(error, 'recipients_changed')) continue;
        throw error;
      }
    }
  }
  // Seals each item for whoever may open it once a change is made, as Foundation lists them, for the change to carry.
  async sharing(input: string | Array<z.infer<typeof KeySharingItem>>) {
    const items = typeof input === 'string' ? (await this.api.json(input, {}, listOf(KeySharingItem))).items : input;
    const updates: Record<string, { version: number; content: SealedItemValue }> = {};
    for (const item of items) {
      const current = await this.read(item.id);
      if (current.version !== item.version)
        throw new ClientFailure('changed', 'This item changed. Reload it before changing who opens it.');
      updates[item.id] = { version: item.version, content: await this.reseal(current.content, item.recipients) };
    }
    return updates;
  }
  // Items someone may open that are not sealed for them yet, which this device can seal again.
  async pendingProtection() {
    return (await this.api.json('/api/principals/' + this.principalId + '/reprotection', {}, listOf(Reprotection))).items;
  }
  // Seals the item again for everyone who may open it now.
  async reprotect(id: string) {
    const previous = await this.read(id);
    const resource = await this.api.json('/api/resources/' + Id.parse(id), {}, Resource);
    return this.write({ id, ownerId: resource.ownerId }, resource.name,
      recipients => this.reseal(previous.content, recipients), { previous });
  }
  // Seals each listed item again on its own: one that cannot change now is left, with the reason, for another time.
  async reprotectPending(onProgress?: (progress: { completed: number; total: number }) => void) {
    const done: string[] = [], failed: Array<{ id: string; code: string }> = [];
    const items = await this.pendingProtection();
    let completed = 0;
    onProgress?.({ completed, total: items.length });
    for (const item of items) {
      try {
        await this.reprotect(item.id);
        done.push(item.id);
      } catch (error) {
        failed.push({ id: item.id, code: error && typeof error === 'object' && 'code' in error && typeof error.code === 'string'
          ? error.code : 'failure' });
      }
      onProgress?.({ completed: ++completed, total: items.length });
    }
    return { done, failed };
  }
  // The items to open for a command, with the application each connection was made with.
  async sourceContents(ids: string[]) {
    const sources = new Map<string, Saved>();
    for (const id of new Set(ids)) sources.set(id, await this.read(id));
    for (const source of [...sources.values()]) {
      const kept = ItemData.parse(source.content.metadata);
      const appId = kept.kind === 'connection' && kept.connection.kind === 'managed' ? kept.connection.appId : null;
      if (appId && !sources.has(appId)) sources.set(appId, await this.read(appId));
    }
    return sources;
  }
}
