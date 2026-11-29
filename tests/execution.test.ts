import test from 'node:test';
import assert from 'node:assert/strict';
import { fixture } from './support.js';
import { createContext } from '../server/context.js';
import { MemoryObjects } from './fakes.js';
import { ObjectResource, listOf } from '../shared/contracts.js';
import { OperationView, RequestView } from '../shared/operations.js';
import { buildApp } from '../server/app.js';

test('オブジェクトを更新し、同時編集と保存容量の超過を拒否して現在の内容を保持する', async (t) => {
  const f = await fixture(),
    storage = new MemoryObjects(),
    c = await createContext({ ...f.config, FOUNDATION_INCLUDED_STORAGE_BYTES: 10 }, { db: f.db, mailer: f.mailer, storage });
  t.after(() => f.close());
  const owner = await f.person();
  const first = await c.objects.upload(
    owner.actor,
    owner.actor.id,
    'note.txt',
    Buffer.from('one'),
    'text/plain',
  );
  const updated = await c.objects.upload(
    owner.actor,
    owner.actor.id,
    'note.txt',
    Buffer.from('two'),
    'text/plain',
    first,
  );
  await assert.rejects(
    () => c.objects.upload(owner.actor, owner.actor.id, 'note.txt', Buffer.from('old'), 'text/plain', first),
    { code: 'changed' },
  );
  assert.equal(Buffer.from(await c.objects.content(owner.actor, updated)).toString(), 'two');
  await assert.rejects(
    () =>
      c.objects.upload(
        owner.actor,
        owner.actor.id,
        'large.txt',
        Buffer.from('more than ten bytes'),
        'text/plain',
      ),
    { code: 'storage_capacity' },
  );
  await c.objects.remove(owner.actor, updated);
  assert.equal(storage.objects.size, 0);
});

test('通常のファイルアップロードと依頼からの更新を同じ利用者の権限と保存処理で行う', async t => {
  const f = await fixture(), c = await createContext(f.config, { db: f.db, mailer: f.mailer, storage: new MemoryObjects() });
  const app = await buildApp(c); t.after(async () => { await app.close(); await f.close(); });
  const owner = await f.person('File owner'), sender = await f.person('Sender');
  const headers = { authorization: 'Bearer ' + owner.token };
  const created = await app.inject({ method: 'POST', url: '/api/principals/' + owner.actor.id + '/objects?name=note.txt&contentType=text/plain',
    headers: { ...headers, 'content-type': 'application/octet-stream' }, payload: Buffer.from('one') });
  assert.equal(created.statusCode, 201, created.body);
  const file = ObjectResource.parse(created.json());
  const listed = await app.inject({ url: '/api/principals/' + owner.actor.id + '/resources?kind=object', headers });
  assert.equal(listed.statusCode, 200, listed.body);
  assert.deepEqual(listed.json().items.map((item: { id: string }) => item.id), [file.id]);
  const session = await app.inject({ url: '/api/session', headers });
  assert.equal(session.json().features.storage, true);
  const link = await app.inject({ method: 'POST', url: '/api/resources/' + file.id + '/link', headers, payload: {} });
  assert.equal(link.statusCode, 200, link.body);
  assert.equal(link.json().url, 'https://files.example/' + (await c.resources.get(file.id)).private_data + '?expires=900');
  const update = { id: file.id, version: file.version, contentType: 'text/plain' };
  const asked = await app.inject({ method: 'POST', url: '/api/requests', headers: { authorization: 'Bearer ' + sender.token },
    payload: { to: owner.actor.id, operation: { name: 'object.update', input: { ...update, bytes: Buffer.from('two').toString('base64url') } } } });
  assert.equal(asked.statusCode, 201, asked.body);
  const answered = await app.inject({ method: 'POST', url: '/api/requests/' + asked.json().id + '/approve', headers, payload: {} });
  assert.equal(answered.statusCode, 200, answered.body);
  const approved = RequestView.parse(answered.json());
  assert.equal(approved.state, 'approved');
  const content = await app.inject({ url: '/api/resources/' + file.id + '/content', headers });
  assert.equal(content.body, 'two');
  const stale = await app.inject({ method: 'PUT', url: '/api/resources/' + file.id + '/content?version=' + file.version,
    headers: { ...headers, 'content-type': 'application/octet-stream' }, payload: Buffer.from('old') });
  assert.equal(stale.statusCode, 409, stale.body);
  const history = await app.inject({ url: '/api/operations', headers });
  assert.equal(history.statusCode, 200, history.body);
  const { items } = listOf(OperationView).parse(history.json());
  const saved = items.find(item => item.name === 'object.create');
  assert.deepEqual(saved?.input, { ownerId: owner.actor.id, name: file.name, contentType: 'text/plain' });
  assert.deepEqual(saved?.result, file);
  assert.deepEqual(approved.operation.input, update);
  const replaced = items.find(item => item.id === approved.performed?.id);
  assert.deepEqual(replaced?.input, update);
  assert.equal(ObjectResource.parse(replaced?.result).version, file.version + 1);
});

test('保存に失敗したファイルを再送せずに保存し直し、同じ操作IDで結果を確認する', async t => {
  const f = await fixture(), storage = new MemoryObjects();
  const c = await createContext(f.config, { db: f.db, mailer: f.mailer, storage });
  const app = await buildApp(c); t.after(async () => { await app.close(); await f.close(); });
  const owner = await f.person('File owner');
  const headers = { authorization: 'Bearer ' + owner.token };
  const input = { ownerId: owner.actor.id, name: 'retry.txt', contentType: 'text/plain' };
  const bytes = Buffer.from('saved on retry'), id = crypto.randomUUID();
  const submit = () => app.inject({ method: 'POST', url: '/api/operations', headers,
    payload: { id, name: 'object.create', input: { ...input, bytes: bytes.toString('base64url') } } });
  const put = storage.put.bind(storage);
  storage.put = async () => { throw new Error('Storage unavailable'); };
  assert.equal((await submit()).statusCode, 500);
  const failed = OperationView.parse((await app.inject({ url: '/api/operations/' + id, headers })).json());
  assert.equal(failed.state, 'failed');
  assert.equal(failed.canPerform, true);

  storage.put = put;
  const resumed = await app.inject({ method: 'POST', url: '/api/operations/' + id + '/perform', headers, payload: {} });
  assert.equal(resumed.statusCode, 200, resumed.body);
  const saved = OperationView.parse(resumed.json());
  assert.equal(saved.state, 'succeeded');
  assert.deepEqual(saved.input, input);
  const file = ObjectResource.parse(saved.result);
  const downloaded = await app.inject({ url: '/api/resources/' + file.id + '/content', headers });
  assert.equal(downloaded.statusCode, 200);
  assert.deepEqual(downloaded.rawPayload, bytes);
  const repeated = await submit();
  assert.equal(repeated.statusCode, 201, repeated.body);
  const replayed = OperationView.parse(repeated.json());
  assert.deepEqual([replayed.id, replayed.state, replayed.result], [saved.id, saved.state, saved.result]);
});

test('保存容量を複数プリンシパルで共有し、合計が上限を超える保存を拒否する', async (t) => {
  const f = await fixture();
  t.after(f.close);
  const c = await createContext({ ...f.config, FOUNDATION_INCLUDED_STORAGE_BYTES: 5 }, { db: f.db, storage: new MemoryObjects() });
  const owners = [await f.person('First'), await f.person('Second')];
  const files = await Promise.allSettled(
    owners.map(({ actor }) => c.objects.upload(actor, actor.id, 'note.txt', Buffer.from('abc'), 'text/plain')),
  );
  assert.equal(files.filter((result) => result.status === 'fulfilled').length, 1);
  const rejected = files.find((result) => result.status === 'rejected');
  assert.ok(rejected?.status === 'rejected');
  assert.equal(rejected.reason.code, 'storage_capacity');
  for (const [index, result] of files.entries()) {
    if (result.status === 'fulfilled') {
      assert.equal(Buffer.from(await c.objects.content(owners[index]!.actor, result.value)).toString(), 'abc');
      await c.objects.remove(owners[index]!.actor, result.value);
    }
  }
  await c.objects.upload(owners[1]!.actor, owners[1]!.actor.id, 'all.txt', Buffer.from('abcde'), 'text/plain');
  await assert.rejects(
    c.objects.upload(owners[0]!.actor, owners[0]!.actor.id, 'more.txt', Buffer.from('a'), 'text/plain'),
    { code: 'storage_capacity' },
  );
});
