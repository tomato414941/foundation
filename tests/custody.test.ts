import test from 'node:test';
import assert from 'node:assert/strict';
import { openExportLine, openValue, resealItem, sealValues, sealedFor } from '../shared/custody.js';
import { base64url, decode, encode, encryptSegment, newContentKey, newIdentityKeys, publicPart, segmentBytes, thumbprint } from '../shared/encryption.js';
import { CustodyClient } from '../shared/client.js';
import type { JsonApi } from '../shared/client.js';
import type { JsonValue } from '../shared/contracts.js';

async function identity() {
  const keys = await newIdentityKeys();
  return { privateKey: keys.encryption, publicKey: publicPart(keys.encryption) };
}
type Person = Awaited<ReturnType<typeof identity>>;
// An item with one hidden value, sealed and opened again.
const sealOne = (bytes: Uint8Array, recipients: Person[], revision: number, metadata: Record<string, JsonValue>) =>
  sealValues([{ name: 'value', bytes }], recipients, revision, metadata);
const openOne = (item: Awaited<ReturnType<typeof sealOne>>, person: Person) => openValue(item, 'value', person.privateKey, person.publicKey);

test('包んだ相手それぞれの秘密鍵で開け、包んでいない相手の鍵では開けない', async () => {
  const [owner, reader, stranger] = await Promise.all([identity(), identity(), identity()]);
  const item = await sealOne(encode('sensitive-value'), [owner, reader], 1, { bytes: 15 });
  assert.equal(decode(await openOne(item, owner)), 'sensitive-value');
  assert.equal(decode(await openOne(item, reader)), 'sensitive-value');
  assert.equal(await sealedFor(item, stranger.publicKey), false);
  await assert.rejects(openOne(item, stranger));
});

test('アイテムの隠した値を名前ごとに包み、名指した値だけを開き、包み直しても同じ値を保つ', async () => {
  const [owner, reader, stranger] = await Promise.all([identity(), identity(), identity()]);
  const metadata: Record<string, JsonValue> = { values: [{ name: 'email', hidden: false, text: 'person@example.test' }, { name: 'password', hidden: true, bytes: 6 },
    { name: 'code', hidden: true, bytes: 4 }] };
  const item = await sealValues([{ name: 'password', bytes: encode('secret') }, { name: 'code', bytes: encode('1234') }], [owner], 1, metadata);
  assert.equal(item.values.length, 2);
  assert.equal(decode(await openValue(item, 'code', owner.privateKey, owner.publicKey)), '1234');
  await assert.rejects(openValue(item, 'email', owner.privateKey, owner.publicKey));
  assert.equal(await sealedFor(item, reader.publicKey), false);
  const shared = await resealItem(item, owner, [owner, reader], 2);
  assert.deepEqual([shared.revision, shared.metadata], [2, metadata]);
  // Sealing again for others wraps each value's key for them, and leaves what it encrypts as it was.
  assert.deepEqual(shared.values.map(({ sealed: { recipients: _recipients, ...content } }) => content),
    item.values.map(({ sealed: { recipients: _recipients, ...content } }) => content));
  assert.equal(decode(await openValue(shared, 'password', reader.privateKey, reader.publicKey)), 'secret');
  await assert.rejects(openValue(shared, 'password', stranger.privateKey, stranger.publicKey));
  await assert.rejects(sealValues([{ name: 'a', bytes: new Uint8Array(600_000) }, { name: 'b', bytes: new Uint8Array(400_001) }], [owner], 1, {}));
});

test('書き出しの行のうち、端末の鍵で開ける値を開いて中身に置き換え、開けない値は包んだまま残して名指す', async () => {
  const [owner, stranger] = await Promise.all([identity(), identity()]);
  const opened = await sealValues([{ name: 'application', bytes: encode('値-1') }], [owner], 1, {}),
    kept = await sealValues([{ name: 'connection', bytes: encode('other') }], [stranger], 1, {});
  const values = await sealValues([{ name: 'value', bytes: encode('値-2') }], [owner], 1, {});
  // A value kept apart from its item, in two segments whose sizes are not multiples of three.
  const large = new Uint8Array(segmentBytes + 5).map((_, index) => index % 251), key = await newContentKey();
  const iv = crypto.getRandomValues(new Uint8Array(12)), segments = [await encryptSegment(key, iv, 0, false, large.subarray(0, segmentBytes)),
    await encryptSegment(key, iv, 1, true, large.subarray(segmentBytes))];
  const apart = await sealValues([{ name: 'file', key, sealed: { iv: base64url(iv), content: { id: crypto.randomUUID(), segments: 2 } } }],
    [owner], 1, {});
  const reader = { segment: async (_id: string, index: number) => segments[index]! };
  const read = async (line: string) => {
    const result = await openExportLine(line, owner, reader);
    let text = '';
    for await (const piece of result.pieces) text += piece;
    return { line: text, ...(result.sealed ? { sealed: result.sealed } : {}) };
  };
  const header = JSON.stringify({ format: 'foundation', version: 5 }),
    relations = JSON.stringify({ type: 'relations', items: [] }),
    request = JSON.stringify({ type: 'request', request: { id: 'request' } });
  assert.deepEqual(await Promise.all([header, relations, request].map(read)), [header, relations, request].map(line => ({ line })));
  const app = await read(JSON.stringify({ type: 'resource', resource: { id: 'app', kind: 'item' }, custody: opened }));
  assert.deepEqual(JSON.parse(app.line), { type: 'resource', resource: { id: 'app', kind: 'item' },
    values: [{ name: 'application', content: Buffer.from('値-1').toString('base64') }] });
  assert.equal(app.sealed, undefined);
  const item = await read(JSON.stringify({ type: 'resource', resource: { id: 'item', kind: 'item' }, custody: values }));
  assert.deepEqual(JSON.parse(item.line), { type: 'resource', resource: { id: 'item', kind: 'item' },
    values: [{ name: 'value', content: Buffer.from('値-2').toString('base64') }] });
  const file = await read(JSON.stringify({ type: 'resource', resource: { id: 'file', kind: 'item' }, custody: apart }));
  assert.deepEqual(Buffer.from(JSON.parse(file.line).values[0].content, 'base64'), Buffer.from(large));
  const sealedLine = JSON.stringify({ type: 'resource', resource: { id: 'connection', kind: 'item' }, custody: kept });
  assert.deepEqual(await read(sealedLine), { line: sealedLine, sealed: 'connection' });
});

test('包んだ相手を、それぞれの公開鍵の指紋で名指す', async () => {
  const [owner, reader] = await Promise.all([identity(), identity()]);
  const item = await sealOne(encode('value'), [owner, reader], 3, { bytes: 5 });
  assert.deepEqual(item.values[0]!.sealed.recipients.map(recipient => recipient.header.kid).sort(),
    (await Promise.all([owner, reader].map(person => thumbprint(person.publicKey)))).sort());
  assert.equal(item.revision, 3);
  assert.deepEqual(item.metadata, { bytes: 5 });
});

test('上限サイズの内容を100人へ包み、最初と最後の相手の鍵で開く', async () => {
  const recipients = await Promise.all(Array.from({ length: 100 }, () => identity()));
  const bytes = new Uint8Array(1_000_000).fill(171);
  const item = await sealOne(bytes, recipients, 1, { bytes: bytes.byteLength });
  assert.deepEqual(await openOne(item, recipients[0]!), bytes);
  assert.deepEqual(await openOne(item, recipients.at(-1)!), bytes);
  await assert.rejects(sealOne(new Uint8Array(1_000_001), recipients.slice(0, 1), 1, {}));
});

test('本番が答えに項目を足しても、端末は使う項目だけを読んで項目を開く', async () => {
  const owner = await identity();
  const content = await sealValues([{ name: 'value', bytes: encode('value') }], [owner], 1,
    { kind: 'values', values: [{ name: 'value', hidden: true, bytes: 5 }] });
  const api: JsonApi = { async json(_path, _options, schema) {
    const value = { version: 3, addedLater: true, content: { ...content, addedLater: { nested: 1 } } };
    return (schema ? schema.parse(value) : value) as never;
  },
    bytes: async path => { throw new Error('Unexpected request: ' + path); },
    put: async path => { throw new Error('Unexpected request: ' + path); },
  };
  const client = new CustodyClient(api, 'https://foundation.test', crypto.randomUUID(), owner);
  assert.equal(decode((await client.itemValue((await client.read(crypto.randomUUID())).content)).bytes), 'value');
});
