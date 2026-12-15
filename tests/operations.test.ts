import test from 'node:test';
import assert from 'node:assert/strict';
import { z } from 'zod';
import { flowFixture, jsonResponse } from './flow-support.js';
import { sealItemValue } from './support.js';
import { Resource, listOf, holdsConnection } from '../shared/contracts.js';
import type { JsonValue } from '../shared/contracts.js';
import { OperationKind, OperationView, RequestView } from '../shared/operations.js';
import { OperationClient } from '../shared/operation-client.js';
import { ConnectionClient } from '../shared/connection-client.js';
import { RemoteFlowStore } from '../shared/operation-continuations.js';
import { decode, encode } from '../shared/encryption.js';
import { ConnectionMaterial } from '../shared/connections.js';
import { DomainError } from '../server/errors.js';
import type { JsonApi } from '../shared/client.js';
import { CustodyClient } from '../shared/client.js';

const made = (value: unknown) => OperationView.parse(value);

test('定義した操作を、持ち主はそのまま行い、ほかの人の依頼では承認したあと同じ持ち主の権限で行う', async t => {
  const f = await flowFixture(); t.after(f.close);
  f.context.definitions.define('message.format', z.object({ text: z.string() }).strict(), ['文章を確認する', 'Review text'],
    async (actor, input) => ({ text: input.text, actorId: actor.id }));
  const kinds = await f.client.api.json('/api/operation-kinds', {}, listOf(OperationKind));
  assert.equal(kinds.items.find(item => item.name === 'message.format')?.title.ja, '文章を確認する');
  const direct = made(await f.client.api.json('/api/operations', { method: 'POST', body: { name: 'message.format', input: { text: 'Hello' } } }));
  assert.equal(direct.state, 'succeeded'); assert.equal(direct.requestId, null);
  assert.deepEqual(direct.result, { text: 'Hello', actorId: f.owner.actor.id });
  assert.equal(new URL(direct.url).pathname, '/operations/' + direct.id);
  const sender = f.api(f.stranger.token);
  const asked = await sender.json('/api/requests', { method: 'POST', body: { to: f.owner.actor.id,
    operation: { name: 'message.format', input: { text: 'Hello' } } } }, RequestView);
  assert.equal(asked.state, 'pending'); assert.equal(asked.performed, null);
  const answer = await f.client.api.json('/api/requests/' + asked.id + '/approve', { method: 'POST', body: {} }, RequestView);
  assert.equal(answer.state, 'approved');
  const requested = await sender.json('/api/operations/' + answer.performed!.id, {}, OperationView);
  assert.deepEqual(requested.result, direct.result); assert.equal(requested.requestId, asked.id);
  const history = await f.client.api.json('/api/principals/' + f.owner.actor.id + '/operations', {}, listOf(OperationView));
  assert.deepEqual(history.items.map(item => item.id).filter(id => [direct.id, requested.id].includes(id)), [requested.id, direct.id]);
});

test('鍵で封じるアイテムの保存を、持ち主の端末はそのまま行い、依頼では承認のあと手元で封じて保存する', async t => {
  const f = await flowFixture(); t.after(f.close);
  const sender = f.api(f.stranger.token);
  const ordinary = await f.operations.perform({ name: 'item.save', input: { ownerId: f.owner.actor.id,
    name: 'Ordinary', values: [{ name: 'account', hidden: false }, { name: 'password', hidden: true }] } },
    { values: [{ name: 'account', value: 'person@example.test' }, { name: 'password', value: 'ordinary-secret' }] });
  if (!('kind' in ordinary) || ordinary.kind !== 'saved') throw new Error('Expected an item.');
  assert.deepEqual(ordinary.resource.data, { kind: 'values', values: [{ name: 'account', hidden: false, text: 'person@example.test' },
    { name: 'password', hidden: true, bytes: 15 }] });
  const kept = (await f.client.read(ordinary.resource.id)).content;
  assert.equal(decode((await f.client.itemValue(kept, 'password')).bytes), 'ordinary-secret');
  assert.deepEqual(await f.client.itemValue(kept, 'account'), { hidden: false, bytes: encode('person@example.test') });
  await assert.rejects(f.client.itemValue(kept), { code: 'value_required' });
  // Saved again with one value given, it keeps what the other held.
  const changed = await f.operations.perform({ name: 'item.save', input: { ownerId: f.owner.actor.id, name: 'Ordinary',
    resourceId: ordinary.resource.id, version: ordinary.resource.version,
    values: [{ name: 'account', hidden: false }, { name: 'password', hidden: true }] } },
    { values: [{ name: 'account', value: 'other@example.test' }] });
  if (!('kind' in changed) || changed.kind !== 'saved') throw new Error('Expected an item.');
  const again = (await f.client.read(ordinary.resource.id)).content;
  assert.deepEqual([decode((await f.client.itemValue(again, 'account')).bytes), decode((await f.client.itemValue(again, 'password')).bytes)],
    ['other@example.test', 'ordinary-secret']);
  assert.equal((await f.operations.get(ordinary.operationId)).state, 'succeeded');
  const asked = await sender.json('/api/requests', { method: 'POST', body: { to: f.owner.actor.id, operation: {
    name: 'item.save', input: { ownerId: '$approver', name: 'Requested value',
      values: [{ name: 'Access token', hidden: true }] } } } }, RequestView);
  const approved = await f.client.api.json('/api/requests/' + asked.id + '/approve', { method: 'POST', body: {} }, RequestView);
  assert.equal(approved.performed?.state, 'stopped');
  const id = approved.performed!.id;
  const result = await f.operations.continue(id, { values: [{ name: 'Access token', value: 'owner-only-secret' }] });
  if (!('kind' in result) || result.kind !== 'saved') throw new Error('Expected a saved value.');
  assert.equal(await f.openValue(result.resource.id), 'owner-only-secret');
  const completed = await sender.json('/api/requests/' + asked.id, {}, RequestView);
  assert.deepEqual(completed.performed, { id, state: 'succeeded' });
  const row = await f.context.db.one<{ record: string }>('SELECT record FROM operations WHERE id=$1', [id]);
  assert.equal(JSON.stringify(await f.context.vault.decrypt(row!.record, 'operation:' + id)).includes('owner-only-secret'), false);
});

test('UTF-8のBOMを含む隠し値は未変更のまま名前を変えても元のバイト列を保ち、表示へ切り替えてもBOMを落とさない', async t => {
  const f = await flowFixture(); t.after(f.close);
  const bomBytes = new Uint8Array([0xef, 0xbb, 0xbf, ...encode('bom-secret\r\nline2\nline3\rline4')]);
  const secondBytes = new Uint8Array([0xef, 0xbb, 0xbf, ...encode('second\nvalue\r\nend')]);
  const created = await f.operations.perform({ name: 'item.save', input: { ownerId: f.owner.actor.id,
    name: 'BOM item', values: [{ name: 'first', hidden: true }, { name: 'second', hidden: true }] } },
    { values: [{ name: 'first', value: new Blob([bomBytes]) }, { name: 'second', value: new Blob([secondBytes]) }] });
  if (!('kind' in created) || created.kind !== 'saved') throw new Error('Expected an item.');
  // Rename item and value names (including swapping two values) while keeping original sealed bytes.
  const swapped = await f.operations.perform({ name: 'item.save', input: { ownerId: f.owner.actor.id,
    name: 'Renamed BOM item', resourceId: created.resource.id, version: created.resource.version,
    values: [{ name: 'second', hidden: true }, { name: 'first', hidden: true }] } },
    { values: [{ name: 'second', kept: 'first' }, { name: 'first', kept: 'second' }] });
  if (!('kind' in swapped) || swapped.kind !== 'saved') throw new Error('Expected an item.');
  const afterSwap = (await f.client.read(created.resource.id)).content;
  assert.deepEqual((await f.client.itemValue(afterSwap, 'second')).bytes, bomBytes);
  assert.deepEqual((await f.client.itemValue(afterSwap, 'first')).bytes, secondBytes);
  // Rename a single value and switch it to shown, then back to hidden without losing BOM or mixed line endings.
  const shown = await f.operations.perform({ name: 'item.save', input: { ownerId: f.owner.actor.id,
    name: 'Renamed BOM item', resourceId: swapped.resource.id, version: swapped.resource.version,
    values: [{ name: 'renamed', hidden: false }] } }, { values: [{ name: 'renamed', kept: 'second' }] });
  if (!('kind' in shown) || shown.kind !== 'saved') throw new Error('Expected an item.');
  assert.deepEqual(shown.resource.data, { kind: 'values', values: [{ name: 'renamed', hidden: false, text: '\ufeffbom-secret\r\nline2\nline3\rline4' }] });
  const hiddenAgain = await f.operations.perform({ name: 'item.save', input: { ownerId: f.owner.actor.id,
    name: 'Renamed BOM item', resourceId: shown.resource.id, version: shown.resource.version,
    values: [{ name: 'renamed', hidden: true }] } }, { values: [{ name: 'renamed', kept: 'renamed' }] });
  if (!('kind' in hiddenAgain) || hiddenAgain.kind !== 'saved') throw new Error('Expected an item.');
  assert.deepEqual((await f.client.itemValue((await f.client.read(created.resource.id)).content, 'renamed')).bytes, bomBytes);
});

test('依頼でOVHのIDとSecretを暗号化して保存し、アプリの保存を持ち主の操作として行ってから接続を記録する', async t => {
  const f = await flowFixture(); t.after(f.close);
  const sender = f.api(f.stranger.token);
  const asked = await sender.json('/api/requests', { method: 'POST', body: { to: f.owner.actor.id, operation: { name: 'connection.connect', input: { ownerId: '$approver', methodId: 'ovh:client_credentials', fields: { apiRegion: 'eu' }, name: 'OVH account' } } } }, RequestView);
  await assert.rejects(sender.json('/api/requests/' + asked.id + '/approve', { method: 'POST', body: {} }), { code: 'forbidden' });
  const approved = await f.client.api.json('/api/requests/' + asked.id + '/approve', { method: 'POST', body: {
    configuration: { clientId: 'ovh-service-account' },
  } }, RequestView);
  const connect = approved.performed!.id;
  await assert.rejects(f.operations.continue(connect, { clientSecret: 'ovh-service-secret', fields: { apiRegion: 'ca' } }),
    { code: 'operation_changed' });
  const saved = await f.operations.continue(connect, { clientSecret: 'ovh-service-secret' });
  if (!('kind' in saved) || saved.kind !== 'saved') throw new Error('Expected saved credentials.');
  const material = await f.client.connection(saved.resource.id);
  const app = await f.client.application((await f.client.read(material.appId!)).content);
  assert.equal(app.clientId, 'ovh-service-account'); assert.equal(app.clientSecret, 'ovh-service-secret');
  const completed = await sender.json('/api/operations/' + connect, {}, OperationView);
  assert.equal(completed.state, 'succeeded'); assert.equal((completed.result as { id: string }).id, saved.resource.id);
  assert.equal(completed.input.appId, material.appId);
  const history = await f.client.api.json('/api/operations', {}, listOf(OperationView));
  const application = history.items.find(item => item.name === 'app.save');
  assert.equal(application?.requestId, null); assert.equal((application?.result as { id: string }).id, material.appId);
  await assert.rejects(sender.json('/api/resources/' + saved.resource.id + '/custody'), { code: 'forbidden' });
  for (const id of [connect, application!.id]) {
    const row = await f.context.db.one<{ record: string }>('SELECT record FROM operations WHERE id=$1', [id]);
    assert.equal(JSON.stringify(await f.context.vault.decrypt(row!.record, 'operation:' + id)).includes('ovh-service-secret'), false);
  }
});

test('依頼された接続の設定を保ったまま足りない設定を補い、秘密の値は手元で暗号化して保存する', async t => {
  const f = await flowFixture(); t.after(f.close);
  const asked = await f.api(f.stranger.token).json('/api/requests', { method: 'POST', body: { to: f.owner.actor.id, operation: { name: 'connection.connect', input: { ownerId: f.owner.actor.id, methodId: 'zendesk:token',
      name: 'Support account', fields: { subdomain: 'workspace' } } } } }, RequestView);
  const id = (await f.client.api.json('/api/requests/' + asked.id + '/approve', { method: 'POST', body: {} }, RequestView)).performed!.id;
  const plan = { id, name: 'connection.connect', input: (await f.operations.get(id)).input, held: true, continuation: null };
  const configured = await f.operations.configure(plan, { fields: { email: 'owner@example.com' } });
  assert.deepEqual(configured.input.fields, { subdomain: 'workspace', email: 'owner@example.com' });
  await assert.rejects(f.operations.configure(plan, { fields: { subdomain: 'other' } }), { code: 'operation_changed' });
  await assert.rejects(f.operations.configure(plan, { fields: { token: 'private-token' } }), { code: 'encrypted_input_required' });
  const altered = ConnectionMaterial.parse({ format: 3, methodId: 'zendesk:token', method: await f.method('zendesk:token'),
    generation: crypto.randomUUID(), appId: null, appGeneration: null,
    fields: { subdomain: 'other', email: 'owner@example.com', token: 'private-token' } });
  await assert.rejects(f.client.saveFields({ id: crypto.randomUUID(), ownerId: f.owner.actor.id }, 'Support account', altered, {
    commit: async write => {
      const committed = await f.operations.commit(configured, write as unknown as JsonValue);
      return f.client.api.json('/api/resources/' + (committed.result as { id: string }).id, {}, Resource);
    },
  }), { code: 'operation_changed' });
  assert.equal((await f.operations.get(id)).state, 'failed');
  const result = await f.operations.continue(id, { fields: { token: 'private-token' } });
  if (!('kind' in result) || result.kind !== 'saved' || !holdsConnection(result.resource)) throw new Error('Expected a saved connection.');
  assert.deepEqual(result.resource.data.connection.fields, { subdomain: 'workspace', email: 'owner@example.com' });
  assert.equal((await f.operations.get(id)).state, 'succeeded');
  assert.equal(decode(await f.client.value((await f.client.read(result.resource.id)).content, 'token')), 'private-token');
});

test('操作が失敗しても承認を保ち、承認者が同じ操作をやり直すと結果を更新する', async t => {
  const f = await flowFixture(); t.after(f.close);
  let attempts = 0;
  f.context.definitions.define('counter.check', z.object({}).strict(), ['確かめる', 'Check'], async () => {
    if (++attempts === 1) throw new DomainError(400, 'temporarily_unavailable', 'Try again.');
    return { attempts };
  });
  const sender = f.api(f.stranger.token);
  const asked = await sender.json('/api/requests', { method: 'POST', body: { to: f.owner.actor.id,
    operation: { name: 'counter.check', input: {} } } }, RequestView);
  const path = '/api/requests/' + asked.id;
  const approved = await f.client.api.json(path + '/approve', { method: 'POST', body: {} }, RequestView);
  assert.equal(approved.state, 'approved'); assert.equal(approved.performed?.state, 'failed');
  const operation = '/api/operations/' + approved.performed!.id;
  const failed = await f.client.api.json(operation, {}, OperationView);
  assert.deepEqual(failed.error, { code: 'temporarily_unavailable', message: 'Try again.' });
  assert.equal(failed.canPerform, true);
  assert.equal((await sender.json(operation, {}, OperationView)).canPerform, false);
  await assert.rejects(sender.json(operation + '/perform', { method: 'POST', body: {} }), { code: 'forbidden' });
  const retried = made(await f.client.api.json(operation + '/perform', { method: 'POST', body: {} }));
  assert.deepEqual(retried.result, { attempts: 2 });
  const completed = await sender.json(path, {}, RequestView);
  assert.equal(completed.state, 'approved'); assert.deepEqual(completed.performed, { id: failed.id, state: 'succeeded' });
});

test('承認のあと操作を始める前に処理が止まっても、止まったままの操作を承認した権限で続けて行う', async t => {
  const f = await flowFixture(); t.after(f.close);
  const asked = await f.api(f.stranger.token).json('/api/requests', { method: 'POST', body: { to: f.owner.actor.id,
    operation: { name: 'principal.create', input: { ownerId: '$approver', name: 'Resumed group' } } } }, RequestView);
  const runApproved = f.context.operations.runApproved.bind(f.context.operations);
  f.context.operations.runApproved = async () => { throw new Error('Process stopped after recording approval.'); };
  await assert.rejects(f.client.api.json('/api/requests/' + asked.id + '/approve', { method: 'POST', body: {} }), { status: 500 });
  f.context.operations.runApproved = runApproved;
  const approved = await f.client.api.json('/api/requests/' + asked.id, {}, RequestView);
  assert.equal(approved.state, 'approved'); assert.equal(approved.performed?.state, 'stopped');
  await f.context.operations.runApprovedPending();
  const resumed = await f.client.api.json('/api/operations/' + approved.performed!.id, {}, OperationView);
  assert.equal(resumed.state, 'succeeded'); assert.equal(resumed.actor.id, f.owner.actor.id);
  const groups = await f.context.db.all('SELECT id FROM principals WHERE owner_id=$1 AND name=$2', [f.owner.actor.id, 'Resumed group']);
  assert.equal(groups.length, 1); assert.equal((resumed.result as { id: string }).id, groups[0]!.id);
});

test('行ったあとの記録を保存できなかった操作は結果不明とし、同じ処理を自動では繰り返さない', async t => {
  const f = await flowFixture(); t.after(f.close);
  let effects = 0, loseRecord = false;
  const encrypt = f.context.vault.encrypt.bind(f.context.vault);
  f.context.vault.encrypt = async (value, purpose) => {
    if (loseRecord) { loseRecord = false; throw new Error('Connection lost while saving the result.'); }
    return encrypt(value, purpose);
  };
  f.context.definitions.define('counter.commit', z.object({}).strict(), ['保存する', 'Save'], async () => {
    effects++; loseRecord = true; return { count: effects };
  });
  const id = crypto.randomUUID();
  await assert.rejects(f.client.api.json('/api/operations', { method: 'POST', body: { id, name: 'counter.commit', input: {} } }), { status: 500 });
  const recovered = await f.client.api.json('/api/operations/' + id, {}, OperationView);
  assert.equal(recovered.state, 'uncertain'); assert.equal(recovered.error?.code, 'operation_uncertain');
  assert.equal(recovered.canPerform, false);
  await assert.rejects(f.client.api.json('/api/operations/' + id + '/perform', { method: 'POST', body: {} }), { code: 'operation_uncertain' });
  assert.equal(effects, 1);
});

test('前のサインインを終えても、同じ本人の新しいサインインで止まっている操作を続けて行う', async t => {
  const f = await flowFixture(); t.after(f.close);
  const login = async () => {
    const session = await f.context.authentication.session(f.owner.actor.id, f.owner.actor.credentialId);
    const api: JsonApi = { async json(path, options = {}, schema) {
      const response = await f.app.inject({ method: (options.method ?? 'GET') as 'GET', url: path,
        headers: { cookie: 'foundation_session=' + session.token, origin: f.config.origin },
        ...(options.body === undefined ? {} : { payload: options.body as object }) });
      const value = response.json();
      if (response.statusCode >= 400) throw new DomainError(response.statusCode, value.error.code, value.error.message);
      return schema ? schema.parse(value) : value;
    },
    bytes: async path => { throw new Error('Unexpected request: ' + path); },
    put: async path => { throw new Error('Unexpected request: ' + path); },
  };
    const custody = new CustodyClient(api, f.config.origin, f.owner.actor.id, f.owner.keys);
    return { session, api, operations: new OperationClient(custody, new ConnectionClient(custody, new RemoteFlowStore(custody))) };
  };
  const asked = await f.api(f.stranger.token).json('/api/requests', { method: 'POST', body: { to: f.owner.actor.id, operation: { name: 'item.save', input: { ownerId: f.owner.actor.id, name: 'Continued after sign-in', values: [{ name: 'value', hidden: true }] } } } }, RequestView);
  const first = await login();
  const approved = await first.api.json('/api/requests/' + asked.id + '/approve', { method: 'POST', body: {} }, RequestView);
  await f.context.authentication.signout(first.session.actor);
  const fresh = await login(), completed = await fresh.operations.continue(approved.performed!.id, { values: [{ name: 'value', value: 'continued-private-value' }] });
  if (!('kind' in completed) || completed.kind !== 'saved') throw new Error('Expected a saved value.');
  assert.equal(await f.openValue(completed.resource.id), 'continued-private-value');
});

test('サービスでの許可を待つ接続をやめると、操作は取りやめとして残る', async t => {
  const f = await flowFixture(); t.after(f.close);
  const connections = new ConnectionClient(f.client, new RemoteFlowStore(f.client)), operations = new OperationClient(f.client, connections);
  const started = await operations.perform({ name: 'connection.connect', input: { ownerId: f.owner.actor.id,
    methodId: 'openrouter:oauth', name: 'Cancelled connection' } });
  if (!('flow' in started)) throw new Error('Expected a connection.');
  const waiting = await operations.get(started.flow.operationId);
  assert.equal(waiting.state, 'in_progress'); assert.equal(waiting.continuation?.id, started.flow.id);
  assert.equal((await connections.cancel(started.flow.id)).kind, 'cancelled');
  const ended = await operations.continue(started.flow.operationId);
  assert.equal('state' in ended && ended.state, 'cancelled');
});

test('相手の同意が要る譲渡は相手への依頼になり、相手が承認すると一度だけ行われる', async t => {
  const f = await flowFixture(); t.after(f.close);
  const item = await f.keepValue('Handoff', 'handoff-value');
  const content = await sealItemValue('handoff-value', await f.context.custody.ownerRecipients(f.stranger.actor.id), 2);
  const asked = RequestView.parse(await f.client.api.json('/api/operations', { method: 'POST', body: { name: 'resource.transfer',
    input: { id: item.id, to: f.stranger.actor.id, version: item.version, content } } }));
  assert.equal(asked.to?.id, f.stranger.actor.id); assert.equal(asked.proposal?.kind, 'transfer');
  assert.equal((await f.resources.get(item.id)).owner_id, f.owner.actor.id);
  const recipient = f.api(f.stranger.token);
  const approved = await recipient.json('/api/requests/' + asked.id + '/approve', { method: 'POST', body: {} }, RequestView);
  assert.equal(approved.performed?.state, 'succeeded');
  assert.equal((await f.resources.get(item.id)).owner_id, f.stranger.actor.id);
  const transfer = await f.client.api.json('/api/operations/' + approved.performed!.id, {}, OperationView);
  assert.equal(transfer.actor.id, f.owner.actor.id);
  await assert.rejects(recipient.json('/api/requests/' + asked.id + '/approve', { method: 'POST', body: {} }), { code: 'request_answered' });
});

test('同じIDで送った操作は一度だけ行い、違う入力でのIDの使い回しを拒む', async t => {
  const f = await flowFixture(); t.after(f.close);
  const id = crypto.randomUUID(), body = { id, name: 'principal.create', input: { ownerId: f.owner.actor.id, name: 'Idempotent group' } };
  const first = made(await f.client.api.json('/api/operations', { method: 'POST', body }));
  const repeated = made(await f.client.api.json('/api/operations', { method: 'POST', body }));
  assert.equal(first.id, id); assert.equal(repeated.id, id); assert.deepEqual(repeated.result, first.result);
  const groups = await f.context.db.all('SELECT id FROM principals WHERE owner_id=$1 AND name=$2', [f.owner.actor.id, 'Idempotent group']);
  assert.equal(groups.length, 1);
  await assert.rejects(f.client.api.json('/api/operations', { method: 'POST', body: { ...body,
    input: { ownerId: f.owner.actor.id, name: 'Changed group' } } }), { code: 'operation_conflict' });
});

test('HTTPで送られた変更も操作として行い、相手の同意が要るときは依頼を返す', async t => {
  const f = await flowFixture(() => jsonResponse({ ok: true })); t.after(f.close);
  const item = await f.keepValue('Endpoint handoff', 'handoff-value');
  const content = await sealItemValue('handoff-value', await f.context.custody.ownerRecipients(f.stranger.actor.id), 2);
  const response = await f.app.inject({ method: 'POST', url: '/api/resources/' + item.id + '/transfer',
    headers: { authorization: 'Bearer ' + f.owner.token }, payload: { to: f.stranger.actor.id, version: item.version, content } });
  assert.equal(response.statusCode, 202, response.body);
  const asked = RequestView.parse(response.json());
  assert.equal(asked.state, 'pending'); assert.equal(asked.from.id, f.owner.actor.id);
  const renamed = await f.app.inject({ method: 'PATCH', url: '/api/principals/' + f.owner.actor.id,
    headers: { authorization: 'Bearer ' + f.owner.token }, payload: { name: 'Renamed through HTTP' } });
  assert.equal(renamed.statusCode, 200, renamed.body);
  const history = await f.client.api.json('/api/operations', {}, listOf(OperationView));
  assert.equal(history.items[0]?.name, 'principal.rename'); assert.equal(history.items[0]?.state, 'succeeded');
});
