import { z } from 'zod';
import type { JWK } from 'jose';
import { RequestView } from './operations.js';
import { ApplicationMetadata, CatalogMethod, ConnectionMetadata, Id, ItemData, Recipient, Resource, applicationValue, connectionValue,
  listOf } from './contracts.js';
import type { ItemMetadata, MethodDescription, PublicEncryptionKey, ResourceView } from './contracts.js';
import { catalogDefinition } from './connection-methods.js';
import { AppMaterial, accountValue, fieldConnection, fieldValues, keepsFields, openConnection } from './connections.js';
import type { ConnectionState } from './connections.js';
import type { ConnectionLabels } from './connections.js';
import { openValue, resealItem, sealValues, sealedFor } from './custody.js';
import type { SealedItemValue } from './custody.js';
import { KeySharingItem, ProtectedRead, Reprotection } from './protocol.js';
import type { ProtectedWrite } from './protocol.js';
import { decode, encode } from './encryption.js';

export interface JsonApi {
  json<T = unknown>(path: string, options?: { method?: string; body?: unknown; signal?: AbortSignal }, schema?: z.ZodType<T>): Promise<T>;
}
export class ClientFailure extends Error {
  constructor(readonly code: string, message: string) { super(message); }
}
// The key this device opens what is sealed for its principal with.
export interface DeviceKeys { publicKey: PublicEncryptionKey; privateKey: JWK | CryptoKey }
// Where a value is saved: an item there is, or a new one of the owner's.
export interface ItemTarget { id: string; ownerId: string }
type Saved = { content: SealedItemValue; version: number };
// A value to save in an item: text anyone who sees the item reads, or content sealed for those who may open it.
export type ItemValueInput = { name: string; hidden: false; text: string } | { name: string; hidden: true; bytes: Uint8Array };
const errorIs = (error: unknown, ...codes: Array<string | number>) => !!error && typeof error === 'object' &&
  (('code' in error && codes.includes(String(error.code))) || ('status' in error && codes.includes(Number(error.status))));
// What holds nothing sealed uses the same transfer operation without opening this device's private key.
export async function transferResource(api: JsonApi, id: string, to: string, open: () => CustodyClient | Promise<CustodyClient>) {
  Id.parse(to);
  const resource = await api.json('/api/resources/' + Id.parse(id), {}, Resource);
  if (resource.kind === 'item') return (await open()).transferProtected(resource, to);
  return api.json('/api/resources/' + id + '/transfer', { method: 'POST', body: { to, version: resource.version } },
    z.union([Resource, RequestView]));
}
// What is kept beside an item's sealed values: each value, a hidden one by its size, and the connection it holds or the
// application it is.
function itemMetadata(values: Array<ItemValueInput | { name: string; hidden: true; bytes: Uint8Array }>,
  kept: { method?: string; connection?: z.infer<typeof ConnectionMetadata>; application?: z.infer<typeof ApplicationMetadata> }): ItemMetadata {
  return ItemData.parse({ values: values.map(value => value.hidden ? { name: value.name, hidden: true, bytes: value.bytes.byteLength } : value),
    ...(kept.method ? { method: kept.method } : {}),
    ...(kept.connection ? { connection: kept.connection } : {}), ...(kept.application ? { application: kept.application } : {}) });
}
// Opens and seals what its principal keeps. Foundation decides who may open an item: the device seals each value for
// everyone it lists, each by the key it has now.
export class CustodyClient {
  constructor(readonly api: JsonApi, readonly origin: string, readonly principalId: string, readonly keys: DeviceKeys) {}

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
    return openValue(content, name, this.keys.privateKey, this.keys.publicKey);
  }
  // The values of an item as they are saved again: shown ones as they are read, hidden ones opened.
  async values(content: SealedItemValue): Promise<ItemValueInput[]> {
    const values: ItemValueInput[] = [];
    for (const value of ItemData.parse(content.metadata).values)
      values.push(value.hidden ? { name: value.name, hidden: true, bytes: await this.value(content, value.name) } : value);
    return values;
  }
  // The value of an item a command or a person asks for, as bytes: the one named, or the only one it has.
  async itemValue(content: SealedItemValue, name?: string) {
    const { values } = ItemData.parse(content.metadata);
    const value = name === undefined ? (values.length === 1 ? values[0] : undefined) : values.find(entry => entry.name === name);
    if (!value) throw new ClientFailure('value_required', 'Choose one of the values of this item: ' +
      values.map(entry => entry.name).join(', ') + '.');
    return value.hidden ? { hidden: true, bytes: await this.value(content, value.name) } : { hidden: false, bytes: encode(value.text) };
  }
  // A connection as its holder reads it to use or change it, with its method as the method now is: what was entered
  // for the method, from the item's values, or the tokens Foundation keeps for it, from its one hidden value.
  async opened(content: SealedItemValue, method: MethodDescription): Promise<ConnectionState> {
    const kept = ItemData.parse(content.metadata);
    if (!kept.method) return openConnection(await this.value(content, connectionValue), content.metadata, method);
    const values = [];
    for (const value of await this.values(content))
      values.push({ name: value.name, text: value.hidden ? decode(value.bytes) : value.text });
    return fieldConnection(kept.method, method, values);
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
    return sealValues([{ name: connectionValue, bytes }], recipients, revision, itemMetadata([{ name: connectionValue, hidden: true, bytes }],
      { connection }));
  }
  // Saves an item with these values: its hidden ones are sealed one by one, its shown ones are kept as they are read.
  // An item that holds a connection or is an application says so beside its one hidden value, and one whose values were
  // entered for a method names the method.
  async saveItem(target: ItemTarget, name: string, values: ItemValueInput[], options: { previous?: Saved; method?: string;
    connection?: z.infer<typeof ConnectionMetadata>; application?: z.infer<typeof ApplicationMetadata>;
    labels?: z.infer<typeof ConnectionLabels>;
    commit?: (write: z.infer<typeof ProtectedWrite>) => Promise<ResourceView> } = {}) {
    const metadata = itemMetadata(values, options);
    const hidden = values.flatMap(value => value.hidden ? [{ name: value.name, bytes: value.bytes }] : []);
    return this.write(target, name, recipients => sealValues(hidden, recipients, (options.previous?.content.revision ?? 0) + 1,
      metadata), options);
  }
  // Saves the item that holds a connection: its tokens are the item's one hidden value.
  saveConnection(target: ItemTarget, name: string, bytes: Uint8Array, connection: z.infer<typeof ConnectionMetadata>,
    options: { previous?: Saved; labels?: z.infer<typeof ConnectionLabels>;
      commit?: (write: z.infer<typeof ProtectedWrite>) => Promise<ResourceView> } = {}) {
    return this.saveItem(target, name, [{ name: connectionValue, hidden: true, bytes }], { ...options, connection });
  }
  // Saves what was entered for a method that keeps fields, as the values of an item that names the method. Values the
  // item keeps besides the method's fields stay with it, when this device can open it.
  async saveFields(target: ItemTarget, name: string, state: ConnectionState,
    options: { previous?: Saved; commit?: (write: z.infer<typeof ProtectedWrite>) => Promise<ResourceView> } = {}) {
    const values: ItemValueInput[] = fieldValues(state), { previous } = options;
    if (previous && keepsFields(state.method) && ItemData.parse(previous.content.metadata).method &&
      await sealedFor(previous.content, this.keys.publicKey)) {
      const fields = state.method.config.fields;
      for (const value of await this.values(previous.content))
        if (value.name !== accountValue && !fields.some(field => field.name === value.name)) values.push(value);
    }
    return this.saveItem(target, name, values, { ...options, method: state.methodId });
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
  // Passes the item on, sealed for whoever uses what the new owner holds. Foundation keeps its current owner and content
  // until the new owner accepts it.
  async transferProtected(resource: ResourceView, to: string) {
    const path = '/api/resources/' + resource.id + '/transfer';
    const previous = await this.read(resource.id);
    if (previous.version !== resource.version)
      throw new ClientFailure('changed', 'This item changed. Reload it before transferring it.');
    for (let attempt = 1; ; attempt++) {
      const recipients = (await this.api.json(path + '-recipients?to=' + encodeURIComponent(to), {}, listOf(Recipient))).items;
      const content = await this.reseal(previous.content, recipients);
      try {
        return await this.api.json(path, { method: 'POST', body: { to, content, version: previous.version } },
          z.union([Resource, RequestView]));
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
    if (resource.kind !== 'item') throw new ClientFailure('wrong_kind', 'Only items are sealed again.');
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
  // What this principal holds that was entered for a method and is still kept as one document, as it was before items
  // kept such fields as their values, is kept as the values of its item from now on. One that cannot change now is
  // left for another time.
  async keepEnteredAsValues() {
    const kept: string[] = [];
    for (let after: string | null = null; ;) {
      const page: { items: ResourceView[]; next: string | null } = await this.api.json('/api/principals/' + this.principalId + '/resources?' +
        new URLSearchParams({ holding: 'connection', limit: '200', ...(after ? { after } : {}) }), {}, listOf(Resource));
      for (const item of page.items) {
        if (item.kind !== 'item' || item.ownerId !== this.principalId || item.data.method || !item.permissions.includes('update')) continue;
        try {
          const previous = await this.latest(item.id);
          const method = catalogDefinition(await this.api.json('/api/connections/' + item.id + '/method', {}, CatalogMethod));
          if (!previous.opens || !keepsFields(method)) continue;
          await this.saveFields({ id: item.id, ownerId: item.ownerId }, item.name, await this.opened(previous.content, method), { previous });
          kept.push(item.id);
        } catch { /* Left as it is kept, and tried again the next time. */ }
      }
      if (!page.next) return kept;
      after = page.next;
    }
  }
  // The items to open for a command, with the application each connection was made with.
  async sourceContents(ids: string[]) {
    const sources = new Map<string, Saved>();
    for (const id of new Set(ids)) sources.set(id, await this.read(id));
    for (const source of [...sources.values()]) {
      const appId = ItemData.parse(source.content.metadata).connection?.appId;
      if (appId && !sources.has(appId)) sources.set(appId, await this.read(appId));
    }
    return sources;
  }
}
