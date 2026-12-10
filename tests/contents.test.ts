import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import type { z } from 'zod';
import { fixture } from './support.js';
import { MemoryBucket } from './fakes.js';
import { createContext } from '../server/context.js';
import { buildApp } from '../server/app.js';
import { DomainError } from '../server/errors.js';
import { CustodyClient } from '../shared/client.js';
import type { JsonApi } from '../shared/client.js';
import { contentLimit, sealValues } from '../shared/custody.js';
import { newContentKey, segmentBytes } from '../shared/encryption.js';

// Foundation served to devices whose clients reach it as the CLI and the browser do, with its bucket in memory.
async function served(overrides: Record<string, string> = {}) {
  const f = await fixture(overrides), bucket = new MemoryBucket();
  const c = await createContext(f.config, { db: f.db, mailer: f.mailer, storage: bucket });
  const app = await buildApp(c);
  const failed = (result: { statusCode: number; json(): { error: { code: string; message: string } } }) => {
    if (result.statusCode >= 400) throw new DomainError(result.statusCode, result.json().error.code, result.json().error.message);
  };
  const api = (token: string): JsonApi => ({
    async json<T>(path: string, options: { method?: string; body?: unknown } = {}, schema?: z.ZodType<T>): Promise<T> {
      const result = await app.inject({ method: (options.method ?? 'GET') as 'GET', url: path, headers: { authorization: 'Bearer ' + token },
        ...(options.body !== undefined ? { payload: options.body as object } : {}) });
      failed(result);
      const value = result.statusCode === 204 ? null : result.json();
      return schema ? schema.parse(value) : value as T;
    },
    async bytes(path: string) {
      const result = await app.inject({ url: path, headers: { authorization: 'Bearer ' + token } });
      failed(result);
      return new Uint8Array(result.rawPayload);
    },
    async put(path: string, body: Uint8Array) {
      failed(await app.inject({ method: 'PUT', url: path, payload: Buffer.from(body),
        headers: { authorization: 'Bearer ' + token, 'content-type': 'application/octet-stream' } }));
    },
  });
  const person = async (name: string) => {
    const someone = await f.person(name);
    return { ...someone, client: new CustodyClient(api(someone.token), f.config.origin, someone.actor.id, someone.keys) };
  };
  return { f, c, app, bucket, api, person, close: async () => { await app.close(); await f.close(); } };
}
type Served = Awaited<ReturnType<typeof served>>;
const kept = (s: Served) => [...s.bucket.objects.keys()].filter(key => key.startsWith('contents/')).sort();
// Bytes no stretch of which is likely to appear anywhere else, which begin with a mark a reader of the bucket would see.
const content = (size: number) => Buffer.concat([Buffer.from('FOUNDATION-PLAINTEXT-MARK'), randomBytes(size - 25)]);

test('アイテムが持ちきれない大きいファイルを値として区切って置き、置き場には読めない形で置き、開ける人だけが元のとおりに読める', async t => {
  const s = await served(); t.after(s.close);
  const owner = await s.person('Owner'), stranger = await s.person('Stranger');
  const file = content(2 * segmentBytes + 1000);
  const saved = await owner.client.saveItem({ id: randomUUID(), ownerId: owner.actor.id }, 'video.bin',
    [{ name: 'value', hidden: true, bytes: new Blob([file]) }]);
  assert.deepEqual(saved.kind === 'item' && saved.data.values, [{ name: 'value', hidden: true, bytes: file.byteLength }]);
  const { content: sealed } = await owner.client.read(saved.id), value = sealed.values[0]!.sealed;
  assert.ok('content' in value);
  assert.equal(value.content.segments, 3);
  assert.equal(kept(s).length, 3);
  for (const key of kept(s)) assert.equal(Buffer.from(s.bucket.objects.get(key)!).indexOf('FOUNDATION-PLAINTEXT-MARK'), -1);
  assert.deepEqual(Buffer.from(await owner.client.value(sealed, 'value')), file);
  const pieces = [];
  for await (const piece of owner.client.itemPieces(sealed)) pieces.push(piece);
  assert.deepEqual(pieces.map(piece => piece.byteLength), [segmentBytes, segmentBytes, 1000]);
  await assert.rejects(stranger.client.api.bytes('/api/contents/' + value.content.id + '/segments/0'), { code: 'forbidden' });
});

test('開ける人を増やすと鍵だけを封じ直し、置いた区切りは動かさずに新しく開ける人も読める', async t => {
  const s = await served(); t.after(s.close);
  const owner = await s.person('Owner'), friend = await s.person('Friend');
  const file = content(contentLimit + 10);
  const saved = await owner.client.saveItem({ id: randomUUID(), ownerId: owner.actor.id }, 'report.pdf',
    [{ name: 'value', hidden: true, bytes: file }]);
  const before = new Map([...s.bucket.objects].map(([key, value]) => [key, Buffer.from(value)]));
  const id = (await owner.client.read(saved.id)).content.values[0]!.sealed;
  await s.f.relations.draw(owner.actor, { subjectId: friend.actor.id, relation: 'revealer', objectId: saved.id });
  assert.deepEqual(await owner.client.reprotectPending(), { done: [saved.id], failed: [] });
  const after = (await friend.client.read(saved.id)).content;
  assert.deepEqual('content' in after.values[0]!.sealed && after.values[0]!.sealed.content, 'content' in id && id.content);
  assert.deepEqual(new Map([...s.bucket.objects].map(([key, value]) => [key, Buffer.from(value)])), before);
  assert.deepEqual(Buffer.from(await friend.client.value(after, 'value')), file);
});

test('値は持ちきれる分だけアイテムに入れ、超える分を大きい順に分けて置き、変えない値は封じたまま残す', async t => {
  const s = await served(); t.after(s.close);
  const owner = await s.person('Owner');
  const large = content(700_000), middle = content(400_000), small = Buffer.from('small secret');
  const target = { id: randomUUID(), ownerId: owner.actor.id };
  await owner.client.saveItem(target, 'Files', [{ name: 'large', hidden: true, bytes: large },
    { name: 'middle', hidden: true, bytes: middle }, { name: 'small', hidden: true, bytes: small },
    { name: 'note', hidden: false, text: 'shown' }]);
  const first = await owner.client.read(target.id);
  const apart = (saved: typeof first) => saved.content.values.flatMap(value => 'content' in value.sealed ? [value.name] : []);
  assert.deepEqual(apart(first), ['large']);
  for (const [name, bytes] of [['large', large], ['middle', middle], ['small', small]] as const)
    assert.deepEqual(Buffer.from(await owner.client.value(first.content, name)), bytes);
  // Kept values stay as they are sealed, the one apart included, while another changes.
  await owner.client.saveItem(target, 'Files', [{ name: 'large', hidden: true, kept: 'large' },
    { name: 'middle', hidden: true, kept: 'middle' }, { name: 'small', hidden: true, bytes: Buffer.from('changed') }], { previous: first });
  const second = await owner.client.read(target.id), sealed = (saved: typeof first, name: string) =>
    saved.content.values.find(value => value.name === name)!.sealed;
  const { recipients: _first, ...large1 } = sealed(first, 'large'), { recipients: _second, ...large2 } = sealed(second, 'large');
  assert.deepEqual(large2, large1);
  assert.equal((sealed(second, 'middle') as { ciphertext: string }).ciphertext, (sealed(first, 'middle') as { ciphertext: string }).ciphertext);
  assert.equal(Buffer.from(await owner.client.value(second.content, 'small')).toString(), 'changed');
  assert.deepEqual(Buffer.from(await owner.client.value(second.content, 'large')), large);
});

test('置き換えたり消したりして使われなくなった区切りを、置き場とデータベースから取り除く', async t => {
  const s = await served(); t.after(s.close);
  const owner = await s.person('Owner');
  const target = { id: randomUUID(), ownerId: owner.actor.id };
  await owner.client.saveItem(target, 'Archive', [{ name: 'value', hidden: true, bytes: content(contentLimit + 1) }]);
  const first = await owner.client.read(target.id);
  await owner.client.saveItem(target, 'Archive', [{ name: 'value', hidden: true, bytes: content(contentLimit + 2) }], { previous: first });
  await s.c.contents.collect();
  const second = (await owner.client.read(target.id)).content.values[0]!.sealed;
  assert.ok('content' in second);
  assert.equal(kept(s).length, 1);
  await s.c.resources.delete(owner.actor, await s.c.resources.get(target.id));
  await s.c.contents.collect();
  assert.deepEqual(kept(s), []);
  assert.equal((await s.f.db.one<{ n: number }>('SELECT count(*)::int n FROM value_contents'))!.n, 0);
});

test('他人が置いた区切りや置ききっていない区切りは値にできず、保存されないまま一日を過ぎた区切りを取り除く', async t => {
  const s = await served(); t.after(s.close);
  const owner = await s.person('Owner'), stranger = await s.person('Stranger');
  const start = async (who: Awaited<ReturnType<Served['person']>>, bytes: number) => {
    const { id } = await who.client.api.json<{ id: string }>('/api/contents', { method: 'POST', body: {} });
    await who.client.api.put('/api/contents/' + id + '/segments/0', new Uint8Array(bytes + 16));
    return id;
  };
  const save = async (id: string, segments: number, bytes: number) => {
    const recipients = await owner.client.recipients({ id: randomUUID(), ownerId: owner.actor.id }, false);
    const sealed = await sealValues([{ name: 'value', key: await newContentKey(),
      sealed: { iv: 'AAAAAAAAAAAAAAAA', content: { id, segments } } }], recipients, 1,
      { kind: 'values', values: [{ name: 'value', hidden: true, bytes }] });
    return s.c.custody.put(owner.actor, { id: randomUUID(), name: 'Taken ' + id, ownerId: owner.actor.id, content: sealed });
  };
  const theirs = await start(stranger, 100);
  await assert.rejects(save(theirs, 1, 100), { code: 'invalid_content' });
  const mine = await start(owner, 100);
  await assert.rejects(save(mine, 1, 99), { code: 'invalid_content' });
  await assert.rejects(save(mine, 2, 100), { code: 'invalid_content' });
  await s.f.db.pool.query("UPDATE value_contents SET created_at=now()-interval '26 hours' WHERE id=$1", [theirs]);
  await s.c.contents.collect();
  assert.equal(kept(s).length, 1);
  assert.ok(kept(s)[0]?.startsWith('contents/' + mine + '/'));
});

test('区切りは順に置き、最後の区切りだけを置き直せ、皆で分ける保存容量を超える区切りを断る', async t => {
  const s = await served({ FOUNDATION_INCLUDED_STORAGE_BYTES: '200' }); t.after(s.close);
  const owner = await s.person('Owner'), other = await s.person('Other');
  const segment = (index: number, bytes: number, who = owner) => (id: string) =>
    who.client.api.put('/api/contents/' + id + '/segments/' + index, new Uint8Array(bytes));
  const { id } = await owner.client.api.json<{ id: string }>('/api/contents', { method: 'POST', body: {} });
  await assert.rejects(segment(1, 50)(id), { code: 'segment_order' });
  await assert.rejects(segment(0, 8)(id), { code: 'invalid_segment' });
  await segment(0, 50)(id);
  await segment(0, 120)(id);
  await assert.rejects(segment(1, 50)(id), { code: 'segment_order' });
  await assert.rejects(segment(0, 50, other)(id), { code: 'not_found' });
  const { id: theirs } = await other.client.api.json<{ id: string }>('/api/contents', { method: 'POST', body: {} });
  await assert.rejects(segment(0, 120, other)(theirs), { code: 'storage_capacity' });
  await segment(0, 80, other)(theirs);
  await s.c.contents.collect();
  const mine = kept(s).filter(key => key.startsWith('contents/' + id + '/'));
  assert.equal(mine.length, 1);
  assert.equal(s.bucket.objects.get(mine[0]!)!.byteLength, 120);
});

test('あるアップロードが置き場を待つ間に、別のプリンシパルが区切りを置ける', async t => {
  const s = await served(); t.after(s.close);
  const a = await s.person('First'), b = await s.person('Second');
  const first = await a.client.api.json<{ id: string }>('/api/contents', { method: 'POST', body: {} });
  const second = await b.client.api.json<{ id: string }>('/api/contents', { method: 'POST', body: {} });
  const entered = Promise.withResolvers<void>(), resume = Promise.withResolvers<void>();
  const put = s.bucket.put.bind(s.bucket);
  s.bucket.put = async (key, bytes) => {
    if (key.startsWith('contents/' + first.id + '/')) {
      entered.resolve();
      await resume.promise;
    }
    await put(key, bytes);
  };
  const blocked = a.client.api.put('/api/contents/' + first.id + '/segments/0', new Uint8Array(80));
  await entered.promise;
  const other = b.client.api.put('/api/contents/' + second.id + '/segments/0', new Uint8Array(80));
  try {
    const completed = await Promise.race([other.then(() => true), delay(1000, false, { ref: false })]);
    assert.equal(completed, true, 'The second upload should finish while the first is waiting for storage.');
    assert.equal(s.f.db.pool.idleCount, s.f.db.pool.totalCount, 'The first upload should not hold a DB connection.');
  } finally {
    resume.resolve();
    await Promise.allSettled([blocked, other]);
  }
});

test('未保存の件数と容量をプリンシパル別に制限し、取り消すと枠を戻す', async t => {
  const s = await served({ FOUNDATION_PENDING_CONTENT_COUNT: '2', FOUNDATION_PENDING_CONTENT_BYTES: '100' });
  t.after(s.close);
  const owner = await s.person('Owner'), other = await s.person('Other');
  const start = (who = owner) => who.client.api.json<{ id: string }>('/api/contents', { method: 'POST', body: {} });
  const upload = (id: string, size: number, who = owner) =>
    who.client.api.put('/api/contents/' + id + '/segments/0', new Uint8Array(size + 16));
  const cancel = (id: string, who = owner) => who.client.api.json('/api/contents/' + id, { method: 'DELETE' });
  const first = await start(), second = await start(), separate = await start(other);
  await assert.rejects(start(), { code: 'pending_content_limit' });
  await upload(first.id, 70);
  await assert.rejects(upload(second.id, 35), { code: 'pending_content_capacity' });
  await upload(separate.id, 100, other);
  await assert.rejects(cancel(first.id, other), { code: 'not_found' });
  await cancel(first.id);
  await cancel(first.id);
  await assert.rejects(upload(first.id, 70), { code: 'content_saved' });
  await upload(second.id, 100);
  await start();
  await s.c.contents.collect();
  assert.equal(kept(s).length, 2);
});

test('保存容量が埋まっていても、同サイズのファイルへの差し替えができる', async t => {
  const size = contentLimit + 100;
  const s = await served({ FOUNDATION_INCLUDED_STORAGE_BYTES: String(size) }); t.after(s.close);
  const owner = await s.person('Owner');
  const target = { id: randomUUID(), ownerId: owner.actor.id };
  const file = content(size), replacement = content(size);
  await owner.client.saveItem(target, 'File', [{ name: 'value', hidden: true, bytes: file }]);
  const previous = await owner.client.read(target.id);
  await owner.client.saveItem(target, 'File', [{ name: 'value', hidden: true, bytes: replacement }], { previous });
  const saved = await owner.client.read(target.id);
  assert.deepEqual(Buffer.from(await owner.client.value(saved.content, 'value')), replacement);
});

test('アイテムの保存に失敗したら、アップロードを取り消して次の保存を始められる', async t => {
  const s = await served({ FOUNDATION_PENDING_CONTENT_COUNT: '1' }); t.after(s.close);
  const owner = await s.person('Owner'), target = { id: randomUUID(), ownerId: owner.actor.id };
  const file = content(contentLimit + 100), values = [{ name: 'file', hidden: true as const, bytes: file }];
  const failed = new Error('The item could not be saved.');
  await assert.rejects(owner.client.saveItem(target, 'File', values, { commit: async () => { throw failed; } }), failed);
  await owner.client.saveItem(target, 'File', values);
  await s.c.contents.collect();
  assert.equal(kept(s).length, 1);
  const saved = await owner.client.read(target.id);
  assert.deepEqual(Buffer.from(await owner.client.value(saved.content, 'file')), file);
});

test('書き込みの途中で取り消しても、あとから届いた区切りを回収する', async t => {
  const s = await served(); t.after(s.close);
  const owner = await s.person('Owner');
  const { id } = await owner.client.api.json<{ id: string }>('/api/contents', { method: 'POST', body: {} });
  const entered = Promise.withResolvers<void>(), resume = Promise.withResolvers<void>();
  const put = s.bucket.put.bind(s.bucket);
  s.bucket.put = async (key, bytes) => {
    entered.resolve();
    await resume.promise;
    await put(key, bytes);
  };
  const putResult = assert.rejects(owner.client.api.put('/api/contents/' + id + '/segments/0', new Uint8Array(80)),
    { code: 'content_saved' });
  await entered.promise;
  try {
    await owner.client.api.json('/api/contents/' + id, { method: 'DELETE' });
    await s.c.contents.collect();
  } finally {
    resume.resolve();
    await putResult;
  }
  assert.equal(kept(s).length, 1);
  await s.c.contents.collect();
  assert.equal(kept(s).length, 0);
});

test('置き場が書き込み後に失敗を返した区切りを回収する', async t => {
  const s = await served(); t.after(s.close);
  const owner = await s.person('Owner');
  const { id } = await owner.client.api.json<{ id: string }>('/api/contents', { method: 'POST', body: {} });
  const put = s.bucket.put.bind(s.bucket);
  s.bucket.put = async (key, bytes) => {
    await put(key, bytes);
    throw new Error('The storage response was lost.');
  };
  await assert.rejects(owner.client.api.put('/api/contents/' + id + '/segments/0', new Uint8Array(80)), { status: 500 });
  assert.equal(kept(s).length, 1);
  await s.f.db.pool.query("UPDATE value_contents SET created_at=now()-interval '26 hours' WHERE id=$1", [id]);
  await s.f.db.pool.query("UPDATE value_content_segments SET retry_at=now()-interval '1 minute' WHERE content_id=$1", [id]);
  await s.c.contents.collect();
  assert.equal(kept(s).length, 0);
});

test('回収が一部だけ成功しても、そのアップロードの保存を断り、残りを回収する', async t => {
  const s = await served(); t.after(s.close);
  const owner = await s.person('Owner'), target = { id: randomUUID(), ownerId: owner.actor.id };
  const { id } = await owner.client.api.json<{ id: string }>('/api/contents', { method: 'POST', body: {} });
  await owner.client.api.put('/api/contents/' + id + '/segments/0', new Uint8Array(segmentBytes + 16));
  await owner.client.api.put('/api/contents/' + id + '/segments/1', new Uint8Array(17));
  const count = segmentBytes + 1;
  const sealed = await sealValues([{ name: 'value', key: await newContentKey(),
    sealed: { iv: 'AAAAAAAAAAAAAAAA', content: { id, segments: 2 } } }], await owner.client.recipients(target, false), 1,
  { kind: 'values', values: [{ name: 'value', hidden: true, bytes: count }] });
  await s.f.db.pool.query("UPDATE value_contents SET created_at=now()-interval '26 hours' WHERE id=$1", [id]);
  const entered = Promise.withResolvers<void>(), resume = Promise.withResolvers<void>();
  const remove = s.bucket.remove.bind(s.bucket);
  s.bucket.remove = async keys => {
    await remove(keys.slice(0, 1));
    entered.resolve();
    await resume.promise;
    throw new Error('The rest of the objects could not be removed.');
  };
  const collecting = s.c.contents.collect().catch(error => error);
  await entered.promise;
  const idle = s.f.db.pool.idleCount === s.f.db.pool.totalCount;
  const saving = assert.rejects(s.c.custody.put(owner.actor, { ...target, name: 'Expired archive', content: sealed }), { code: 'invalid_content' });
  try {
    assert.equal(idle, true, 'The collector should not hold a DB connection while deleting from storage.');
    assert.equal(await Promise.race([saving.then(() => true), delay(1000, false, { ref: false })]), true);
  } finally {
    resume.resolve();
    await collecting;
    await saving;
  }
  assert.equal(kept(s).length, 1);
  s.bucket.remove = remove;
  await s.c.contents.collect();
  assert.equal(kept(s).length, 0);
});
