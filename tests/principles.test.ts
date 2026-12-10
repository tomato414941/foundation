import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile, readdir } from 'node:fs/promises';
import { z } from 'zod';
import { flowFixture, jsonResponse } from './flow-support.js';
import { encode } from '../shared/encryption.js';
import { ItemData, Resource, itemStandings, standingOf } from '../shared/contracts.js';
import { OperationClient } from '../shared/operation-client.js';
import { ConnectionClient } from '../shared/connection-client.js';
import { RemoteFlowStore } from '../shared/operation-continuations.js';

type Flow = Awaited<ReturnType<typeof flowFixture>>;

// Why: the user decided that a seal holds only what it cannot do without, and names things by id; an item's name is
// a label kept outside it. A name sealed in goes stale when the item is renamed (SSH keys once showed their old name
// in ssh-add -l), and is more than the seal needs.
// Intent: deposit the same thing twice under different names, each way Foundation makes sealed content, and open
// both. The whole contents are compared, so that no knowledge of their formats and no exceptions are needed.

// Each way Foundation makes sealed content, depositing the same thing under the name given and returning what its
// readers open.
const ways = {
  // A value entered by its owner, kept as the hidden value of an item.
  item: { standing: 'values', deposit: async (f: Flow, name: string) => item(f, saved(await f.operations.perform(
    { name: 'item.save', input: { ownerId: f.owner.actor.id, name, values: [{ name: 'value', hidden: true }] } },
    { values: [{ name: 'value', value: encode('the same value') }] }))) },
  // A private key entered for a connection to a server over SSH.
  ssh: { standing: 'connection', deposit: async (f: Flow, name: string) => item(f, (await f.saveConnection({ methodId: 'ssh:key', name,
    fields: { host: 'server.example.test', user: 'deploy',
      privateKey: '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----\n' } })).id) },
  // An API key entered for a connection.
  connection: { standing: 'connection', deposit: async (f: Flow, name: string) =>
    item(f, (await f.saveConnection({ methodId: 'cloudrift:api_key', name, fields: { token: 'the-same-token' } })).id) },
  // An API key entered for a connection through a connection method of the name given.
  method: { standing: 'connection', deposit: async (f: Flow, name: string) => {
    const method = await f.client.api.json('/api/principals/' + f.owner.actor.id + '/resources', { method: 'POST',
      body: { kind: 'method', name, definition: await f.method('cloudrift:api_key') } }, Resource);
    return item(f, (await f.saveConnection({ methodId: method.id, fields: { token: 'the-same-token' } })).id);
  } },
  // A connection whose tokens Foundation obtains with an application's credentials, and keeps.
  tokens: { standing: 'connection', deposit: async (f: Flow, name: string) => {
    const application = await f.saveApp('shopify:client_credentials', 'Application', { shop: 'example' });
    return item(f, (await f.saveConnection({ methodId: 'shopify:client_credentials', name, appId: application.id })).id);
  } },
  // An application's client secret.
  app: { standing: 'application', deposit: async (f: Flow, name: string) => item(f, saved(await f.operations.perform(
    { name: 'app.save', input: { ownerId: f.owner.actor.id, name, methodId: 'github:oauth', clientId: 'the-same-client' } },
    { clientSecret: 'the-same-secret', fields: {} }))) },
} satisfies Record<string, { standing: Standing; deposit: (f: Flow, name: string) => Promise<Opened> }>;
type Way = keyof typeof ways;
type Standing = (typeof itemStandings)[number];
type Opened = { standing: Standing; content: Uint8Array };
// A way of making each thing an item is to a service, which seals differently: a new one does not compile until a way is
// given above.
const madeBy: Record<Standing, Way> = { values: 'item', connection: 'tokens', application: 'app' };

function saved(result: unknown) {
  const resource = (result as { kind?: string; resource?: { id: string } }).resource;
  if ((result as { kind?: string }).kind !== 'saved' || !resource) throw new Error('Expected a saved item.');
  return resource.id;
}
// An item as its reader opens it: what it is to a service, and the content sealed for it.
async function item(f: Flow, id: string): Promise<Opened> {
  const resource = await f.client.api.json('/api/resources/' + id, {}, Resource);
  if (resource.kind !== 'item') throw new Error('Expected an item.');
  const { content } = await f.client.read(id), standing = standingOf(ItemData.parse(content.metadata));
  // Everything it seals, each hidden value after the other.
  const opened = [];
  for (const { name } of content.values) opened.push(Buffer.from(name + '='), Buffer.from(await f.client.value(content, name)));
  return { standing, content: Buffer.concat(opened) };
}
// Deposits in a database of its own, with the randomness the client draws fixed, so that two deposits differ only in
// the name. Ids drawn this way repeat between the two deposits, which is why they never share a database. Every request
// sent out gets the same response.
async function depositAlone(deposit: (f: Flow, name: string) => Promise<Opened>, name: string) {
  const f = await flowFixture(() => jsonResponse({ value: 'the same value' }));
  const random = globalThis.crypto, counter = { value: 0 };
  const bytes = (length: number) => {
    const out = Buffer.alloc(length);
    for (let at = 0; at < length; at += 32) createHash('sha256').update('fixed ' + counter.value++).digest().copy(out, at);
    return out;
  };
  const getRandomValues = <T extends ArrayBufferView | null>(array: T) => {
    if (array) new Uint8Array(array.buffer, array.byteOffset, array.byteLength).set(bytes(array.byteLength));
    return array;
  };
  const randomUUID = () => {
    const value = bytes(16);
    value[6] = (value[6]! & 0x0f) | 0x40; value[8] = (value[8]! & 0x3f) | 0x80;
    const hex = value.toString('hex');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}` as `${string}-${string}-${string}-${string}-${string}`;
  };
  try {
    Object.assign(random, { getRandomValues, randomUUID });
    const opened = await deposit(f, name);
    return { standing: opened.standing, content: Buffer.from(opened.content) };
  } finally {
    delete (random as Partial<Crypto>).getRandomValues; delete (random as Partial<Crypto>).randomUUID;
    await f.close();
  }
}

for (const way of Object.keys(ways) as Way[]) {
  test(`同じものを違う名前で預けると、封じる中身は同じになる（${way}）`, async () => {
    const first = await depositAlone(ways[way].deposit, 'Alpha');
    const second = await depositAlone(ways[way].deposit, 'ベータ, the second name');
    assert.equal(first.standing, ways[way].standing);
    assert.deepEqual(second.content, first.content);
  });
}

test('封をする種類のそれぞれを、その種類を作る預け方で確かめる', () => {
  assert.deepEqual(Object.keys(madeBy).sort(), [...itemStandings].sort());
  for (const standing of itemStandings) assert.equal(ways[madeBy[standing]].standing, standing);
});

// Why: the user decided that a seal holds only what it cannot do without. A connection being made once had its progress
// sealed with the connection's name and with the method it was made through, that method's name and description
// included, though Foundation keeps them as labels.
// Intent: start connecting through a method under a name and a description given here, open the progress sealed for the
// device that started it, and look for them in it.
test('つなぎかけの接続の進み具合は、接続とつなぎ方の名前や説明を入れずに封をする', async () => {
  const f = await flowFixture();
  try {
    const name = 'ベータ, the second name', description = 'A description given here.';
    const definition = await f.method('openrouter:oauth');
    if (definition.kind !== 'oauth') throw new Error('Expected an OAuth method.');
    const method = await f.client.api.json('/api/principals/' + f.owner.actor.id + '/resources', { method: 'POST',
      body: { kind: 'method', name, definition: { ...definition, config: { ...definition.config, hint: description } } } }, Resource);
    const store = new RemoteFlowStore(f.client);
    const operations = new OperationClient(f.client, new ConnectionClient(f.client, store, f.transport, 'cli'));
    const progress = await operations.perform({ name: 'connection.connect', input: { ownerId: f.owner.actor.id,
      methodId: method.id, name } });
    if (!('flow' in progress)) throw new Error('Expected a connection being made.');
    const sealed = JSON.stringify(await store.records.get(progress.flow.id, z.unknown()));
    assert.equal(sealed.includes(name) || sealed.includes(description), false);
  } finally { await f.close(); }
});

// Why: the user decided that a seal holds only what using a connection needs, and that Foundation copies nothing the
// service keeps about itself. A Salesforce connection once kept the identity URL from its token response, which no
// command receives.
// Intent: for each built-in method that keeps values from a token response, find each of them among the values a
// command receives.
test('トークンの応答から封に残す値は、どれも手元のコマンドに渡す', async () => {
  const directory = new URL('../server/catalog/', import.meta.url);
  for (const file of (await readdir(directory)).filter(name => name.endsWith('.json'))) {
    const service = JSON.parse(await readFile(new URL(file, directory), 'utf8')) as
      { methods: Record<string, { config?: { keep?: string[]; outputs?: Record<string, string> } }> };
    for (const [key, method] of Object.entries(service.methods)) {
      const read = Object.values(method.config?.outputs ?? {});
      for (const kept of method.config?.keep ?? [])
        assert.ok(read.some(pointer => pointer === '/' + kept || pointer.startsWith('/' + kept + '/')),
          `${file} ${key} keeps ${kept} without passing it to commands`);
    }
  }
});
