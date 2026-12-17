import test from 'node:test';
import assert from 'node:assert/strict';
import { fixture, openItemValue, sealItemValue } from './support.js';
import { createContext } from '../server/context.js';
import { buildApp } from '../server/app.js';
import { principal } from '../server/authorization.js';
import { decode } from '../shared/encryption.js';
import { resealItem } from '../shared/custody.js';

test('委任先は持ち主の物を使い、変え、名前を変えられるが共有はできず、一つだけ渡された操作はその物でだけできる', async (t) => {
  const f = await fixture();
  t.after(f.close);
  const owner = await f.person('Owner'), ai = await f.person('Agent'), friend = await f.person('Friend');
  await f.relations.draw(owner.actor, { subjectId: ai.actor.id, relation: 'delegate', objectId: owner.actor.id });
  const file = await f.keep(owner.actor, owner.actor.id, 'report.txt', 'value');
  const other = await f.keep(owner.actor, owner.actor.id, 'notes.txt', 'value');
  assert.equal(await f.authorization.holds(ai.actor.id, file, 'reveal'), true);
  assert.equal(await f.authorization.holds(ai.actor.id, file, 'update'), true);
  assert.equal(await f.authorization.holds(ai.actor.id, file, 'share'), false);
  assert.equal(await f.authorization.holds(ai.actor.id, file, 'rename'), true);
  assert.equal(await f.authorization.holds(owner.actor.id, file, 'rename'), true);
  await f.relations.draw(owner.actor, { subjectId: friend.actor.id, relation: 'reader', objectId: file.id });
  assert.equal(await f.authorization.holds(friend.actor.id, file, 'read'), true);
  assert.equal(await f.authorization.holds(friend.actor.id, file, 'update'), false);
  assert.equal(await f.authorization.holds(friend.actor.id, other, 'read'), false);
  assert.deepEqual((await f.resources.view(friend.actor, file)).permissions, ['read']);
});

test('持ち主としてふるまえる者と一員だけがプリンシパルを決め、持ち主だけが譲り、本人か持ち主が消せる', async (t) => {
  const f = await fixture();
  t.after(f.close);
  const owner = await f.person('Owner'), member = await f.person('Member'), ai = await f.person('Agent');
  const team = await f.principals.create('Team', null, owner.actor.id);
  const joining = { subjectId: member.actor.id, relation: 'member', objectId: team.id };
  await f.relations.draw(owner.actor, joining);
  await f.relations.draw(owner.actor, { subjectId: ai.actor.id, relation: 'delegate', objectId: team.id });
  const view = await f.principals.view(owner.actor, await f.principals.get(team.id));
  assert.deepEqual(view.owner, { id: owner.actor.id, name: 'Owner' });
  assert.ok(view.permissions.includes('transfer') && view.permissions.includes('manage_credentials'));
  const asMember = await f.principals.view(member.actor, await f.principals.get(team.id));
  assert.deepEqual(asMember.permissions, ['read', 'create', 'update', 'share', 'use', 'export']);
  const asAgent = await f.principals.view(ai.actor, await f.principals.get(team.id));
  assert.deepEqual(asAgent.permissions, ['read', 'use']);
  assert.ok(asAgent.createKinds.includes('item'));
  // What the team holds, the delegate opens, changes and removes, but does not let others into or pass on.
  assert.deepEqual(asAgent.items?.item, ['read', 'update', 'delete', 'reveal']);
  assert.deepEqual(view.items?.item, ['read', 'update', 'delete', 'share', 'transfer', 'reveal']);
  assert.equal(await f.authorization.holds(team.id, principal(team.id), 'delete'), true);
});

test('メンバーと委任先は本人のサインイン方法を管理できない', async t => {
  const f = await fixture();
  t.after(f.close);
  const { devices } = await createContext(f.config, { db: f.db, mailer: f.mailer });
  const person = await f.person(), id = person.actor.id;
  const device = await devices.begin('Laptop', person.keys.publicKey);
  const forbidden = { code: 'forbidden' };
  for (const relation of ['member', 'delegate']) {
    const { actor } = await f.person(relation);
    await f.relations.draw(person.actor, { subjectId: actor.id, relation, objectId: id });
    await assert.rejects(f.authentication.issue(actor, id, { name: 'Key', expiresAt: null }), forbidden);
    await assert.rejects(f.authentication.credentials(actor, id), forbidden);
    await assert.rejects(f.authentication.removeCredential(actor, id, person.actor.credentialId!), forbidden);
    await assert.rejects(f.authentication.beginEmail('test@example.com', 'browser', '/', 'en', actor, id), forbidden);
    await assert.rejects(f.authentication.passkeyOptions('browser', { intent: 'register', principalId: id }, actor), forbidden);
    await assert.rejects(devices.approve(actor, device.id, device.code, id), forbidden);
    await assert.rejects(f.keyResets.request(actor, id), forbidden);
  }
});

test('本人、所有者、所有者のメンバーは本人のAPIキーを発行できる', async t => {
  const f = await fixture();
  t.after(f.close);
  const owner = await f.person('Owner'), member = await f.person('Member');
  const team = await f.principals.create('Team', null, owner.actor.id);
  await f.relations.draw(owner.actor, { subjectId: member.actor.id, relation: 'member', objectId: owner.actor.id });
  const first = await f.authentication.issue(owner.actor, team.id, { name: 'Initial key', expiresAt: null });
  const self = await f.authentication.authenticate(first.token);
  assert.equal(self?.id, team.id);
  for (const actor of [member.actor, self!]) {
    const issued = await f.authentication.issue(actor, team.id, { name: 'Key', expiresAt: null });
    assert.equal((await f.authentication.authenticate(issued.token))?.id, team.id);
    await f.authentication.removeCredential(actor, team.id, issued.credential.id);
  }
});

test('主体は自分に引かれた線を外せ、対象で共有できる人も外せる', async (t) => {
  const f = await fixture();
  t.after(f.close);
  const owner = await f.person('Owner'), ai = await f.person('Agent'), stranger = await f.person('Stranger');
  const line = { subjectId: ai.actor.id, relation: 'delegate', objectId: owner.actor.id };
  await f.relations.draw(owner.actor, line);
  await assert.rejects(f.relations.erase(stranger.actor, line), { code: 'forbidden' });
  await f.relations.erase(ai.actor, line);
  assert.equal(await f.authorization.holds(ai.actor.id, principal(owner.actor.id), 'use'), false);
  await f.relations.draw(owner.actor, line);
  await f.relations.erase(owner.actor, line);
  assert.equal(await f.authorization.holds(ai.actor.id, principal(owner.actor.id), 'use'), false);
});

test('鍵で守られた項目にも、見る・開ける・変えるの線を引け、それぞれの権限を与える', async (t) => {
  const f = await fixture();
  t.after(f.close);
  const owner = await f.person('Owner'), editor = await f.person('Editor'), viewer = await f.person('Viewer'), opener = await f.person('Opener');
  const row = await f.keep(owner.actor, owner.actor.id, 'Token', 'value');
  await f.relations.draw(owner.actor, { subjectId: editor.actor.id, relation: 'editor', objectId: row.id });
  await f.relations.draw(owner.actor, { subjectId: viewer.actor.id, relation: 'reader', objectId: row.id });
  await f.relations.draw(owner.actor, { subjectId: opener.actor.id, relation: 'revealer', objectId: row.id });
  assert.equal(await f.authorization.holds(editor.actor.id, row, 'reveal'), true);
  assert.equal(await f.authorization.holds(editor.actor.id, row, 'update'), true);
  assert.equal(await f.authorization.holds(editor.actor.id, row, 'share'), false);
  assert.equal(await f.authorization.holds(viewer.actor.id, row, 'read'), true);
  assert.equal(await f.authorization.holds(viewer.actor.id, row, 'reveal'), false);
  assert.equal(await f.authorization.holds(opener.actor.id, row, 'reveal'), true);
  assert.equal(await f.authorization.holds(opener.actor.id, row, 'update'), false);
  assert.deepEqual((await f.custody.recipients(row)).map(recipient => recipient.id).sort(),
    [owner.actor.id, editor.actor.id, opener.actor.id].sort());
});

test('委任先の線は包み直しを待たずに引けて外せ、委任先は値を変えられても共有はできず、外せば渡さない', async (t) => {
  const f = await fixture();
  t.after(f.close);
  const owner = await f.person('Owner'), ai = await f.person('Agent'), friend = await f.person('Friend');
  const row = await f.keep(owner.actor, owner.actor.id, 'Token', 'owner value');
  const line = { subjectId: ai.actor.id, relation: 'delegate', objectId: owner.actor.id };
  await f.relations.draw(owner.actor, line);
  assert.equal(await f.authorization.holds(ai.actor.id, await f.resources.get(row.id), 'reveal'), true);
  assert.deepEqual(await f.custody.pending(owner.actor, owner.actor.id), [{ id: row.id }]);
  const recipients = await f.custody.recipients(await f.resources.get(row.id));
  await f.custody.put(owner.actor, { id: row.id, name: 'Token', ownerId: owner.actor.id, version: row.version,
    content: await sealItemValue('owner value', recipients, 2) });
  const shared = await f.custody.read(ai.actor, row.id);
  assert.equal(decode(await openItemValue(shared.content, ai.keys)), 'owner value');
  await f.custody.put(ai.actor, { id: row.id, name: 'Token', ownerId: owner.actor.id, version: shared.version,
    content: await sealItemValue('agent value', recipients, 3) });
  await assert.rejects(f.relations.draw(ai.actor, { subjectId: friend.actor.id, relation: 'revealer', objectId: row.id }),
    { code: 'forbidden' });
  await f.relations.erase(owner.actor, line);
  await assert.rejects(f.custody.read(ai.actor, row.id), { code: 'forbidden' });
  const kept = await f.custody.read(owner.actor, row.id);
  assert.equal(decode(await openItemValue(kept.content, owner.keys)), 'agent value');
});

test('委任先も持ち主の項目を作れ、その項目は持ち主と委任先の全員に包む', async (t) => {
  const f = await fixture();
  t.after(f.close);
  const owner = await f.person('Owner'), ai = await f.person('Agent'), friend = await f.person('Friend');
  await f.relations.draw(owner.actor, { subjectId: ai.actor.id, relation: 'delegate', objectId: owner.actor.id });
  const write = async (people: Array<{ keys: { publicKey: typeof owner.keys.publicKey } }>) => ({ id: crypto.randomUUID(),
    name: 'Agent value', ownerId: owner.actor.id,
    content: await sealItemValue('value', people.map(person => person.keys), 1) });
  const created = await f.custody.put(ai.actor, await write([owner, ai]));
  assert.equal(created.owner_id, owner.actor.id);
  await assert.rejects(f.custody.put(ai.actor, await write([owner, ai, friend])), { code: 'recipients_changed' });
  await assert.rejects(f.custody.put(ai.actor, await write([ai])), { code: 'recipients_changed' });
  await assert.rejects(f.custody.put(friend.actor, await write([owner, ai])), { code: 'forbidden' });
});

test('線を「主体は対象の関係」として、対象からも主体からも一覧する', async (t) => {
  const f = await fixture(), context = await createContext(f.config, { db: f.db, mailer: f.mailer }),
    app = await buildApp(context);
  t.after(async () => { await app.close(); await f.close(); });
  const owner = await f.person('Owner'), ai = await f.person('Agent');
  const drawn = await app.inject({ method: 'POST', url: '/api/relations', headers: { authorization: 'Bearer ' + owner.token },
    payload: { subjectId: ai.actor.id, relation: 'delegate', objectId: owner.actor.id } });
  assert.equal(drawn.statusCode, 200, drawn.body);
  const onto = await app.inject({ url: '/api/relations?object=' + owner.actor.id, headers: { authorization: 'Bearer ' + owner.token } });
  assert.deepEqual(onto.json().items.map(({ createdAt: _, ...line }: { createdAt: string }) => line), [{
    subjectId: ai.actor.id, subjectName: 'Agent', relation: 'delegate', objectId: owner.actor.id, objectName: 'Owner', objectType: 'principal',
  }]);
  const from = await app.inject({ url: '/api/relations?subject=' + ai.actor.id, headers: { authorization: 'Bearer ' + ai.token } });
  assert.deepEqual(from.json().items.map((line: { objectId: string }) => line.objectId), [owner.actor.id]);
  assert.equal((await app.inject({ url: '/api/relations?subject=' + ai.actor.id, headers: { authorization: 'Bearer ' + owner.token } })).statusCode, 403);
  assert.equal((await app.inject({ url: '/api/relations', headers: { authorization: 'Bearer ' + owner.token } })).statusCode, 400);
});

// The lines a person may list, without the time each began.
async function listed(app: Awaited<ReturnType<typeof buildApp>>, who: { token: string }, query: string) {
  const response = await app.inject({ url: '/api/relations?' + query, headers: { authorization: 'Bearer ' + who.token } });
  assert.equal(response.statusCode, 200, response.body);
  return response.json().items.map(({ createdAt: _, ...line }: { createdAt: string }) => line);
}

test('持ち主を所有者の線として一覧し、その線は作ったときか譲ったときに始まり、外せず譲ることで変わる', async (t) => {
  const f = await fixture(), { app } = await served(f);
  t.after(async () => { await app.close(); await f.close(); });
  const owner = await f.person('Owner');
  const team = await f.principals.create('Team', null, owner.actor.id), bot = await f.principals.create('Bot', null, owner.actor.id);
  const file = await f.keep(owner.actor, owner.actor.id, 'report.txt', 'value');
  const owned = (id: string, name: string, objectType = 'principal') =>
    ({ subjectId: owner.actor.id, subjectName: 'Owner', relation: 'owner', objectId: id, objectName: name, objectType });
  assert.deepEqual(await listed(app, owner, 'subject=' + owner.actor.id),
    [owned(team.id, 'Team'), owned(bot.id, 'Bot'), owned(file.id, 'report.txt', 'item')]);
  assert.deepEqual(await listed(app, owner, 'object=' + file.id), [owned(file.id, 'report.txt', 'item')]);
  const erased = await app.inject({ method: 'DELETE', url: '/api/relations', headers: { authorization: 'Bearer ' + owner.token },
    payload: { subjectId: owner.actor.id, relation: 'owner', objectId: bot.id } });
  assert.equal(erased.statusCode, 400, erased.body);
  await f.relations.transfer(owner.actor, bot.id, team.id);
  const passed = await app.inject({ url: '/api/relations?object=' + bot.id, headers: { authorization: 'Bearer ' + owner.token } });
  const transferred = await f.db.one<{ created_at: Date }>(
    "SELECT created_at FROM audit_log WHERE action='principal.transfer' AND owner_id=$1", [bot.id]);
  assert.deepEqual(passed.json().items, [{ subjectId: team.id, subjectName: 'Team', relation: 'owner', objectId: bot.id,
    objectName: 'Bot', objectType: 'principal', createdAt: transferred!.created_at.toISOString() }]);
});

test('線の一覧を、関係の種類と対象の種類で絞り込む', async (t) => {
  const f = await fixture(), { app } = await served(f);
  t.after(async () => { await app.close(); await f.close(); });
  const owner = await f.person('Owner'), ai = await f.person('Agent'), friend = await f.person('Friend');
  await f.relations.draw(owner.actor, { subjectId: ai.actor.id, relation: 'delegate', objectId: owner.actor.id });
  const team = await f.principals.create('Team', null, owner.actor.id);
  const file = await f.keep(owner.actor, owner.actor.id, 'report.txt', 'value');
  await f.relations.draw(owner.actor, { subjectId: friend.actor.id, relation: 'reader', objectId: file.id });
  assert.deepEqual(await listed(app, owner, `object=${owner.actor.id}&relation=delegate`), [{ subjectId: ai.actor.id,
    subjectName: 'Agent', relation: 'delegate', objectId: owner.actor.id, objectName: 'Owner', objectType: 'principal' }]);
  assert.deepEqual((await listed(app, owner, `subject=${owner.actor.id}&relation=owner&objectType=principal`))
    .map((line: { objectId: string }) => line.objectId), [team.id]);
  assert.deepEqual((await listed(app, owner, `subject=${owner.actor.id}&objectType=item`))
    .map((line: { objectId: string }) => line.objectId), [file.id]);
  assert.deepEqual((await listed(app, owner, `object=${file.id}&relation=reader`))
    .map((line: { subjectId: string }) => line.subjectId), [friend.actor.id]);
  const unknown = await app.inject({ url: `/api/relations?subject=${owner.actor.id}&objectType=folder`,
    headers: { authorization: 'Bearer ' + owner.token } });
  assert.equal(unknown.statusCode, 400);
});

test('メンバーは所属先が所有するものと共有されたものを一覧でき、委任先は一覧できない', async t => {
  const f = await fixture(), { app } = await served(f);
  t.after(async () => { await app.close(); await f.close(); });
  const owner = await f.person('Owner'), member = await f.person('Member'), friend = await f.person('Friend');
  const delegate = await f.person('Delegate');
  await f.relations.draw(owner.actor, { subjectId: member.actor.id, relation: 'member', objectId: owner.actor.id });
  await f.relations.draw(owner.actor, { subjectId: delegate.actor.id, relation: 'delegate', objectId: owner.actor.id });
  const team = await f.principals.create('Team', null, owner.actor.id);
  const file = await f.keep(owner.actor, owner.actor.id, 'report.txt', 'value');
  const shared = await f.keep(friend.actor, friend.actor.id, 'shared.txt', 'value');
  await f.relations.draw(friend.actor, { subjectId: owner.actor.id, relation: 'reader', objectId: shared.id });
  const query = 'subject=' + owner.actor.id;
  assert.deepEqual((await listed(app, member, query)).map((line: { objectId: string }) => line.objectId),
    [team.id, file.id, shared.id]);
  const denied = await app.inject({ url: '/api/relations?' + query, headers: { authorization: 'Bearer ' + delegate.token } });
  assert.equal(denied.statusCode, 403);
});

// The application over a fixture, and a way to call it as one of its people.
async function served(f: Awaited<ReturnType<typeof fixture>>) {
  const app = await buildApp(await createContext(f.config, { db: f.db, mailer: f.mailer }));
  const call = (who: { token: string }, url: string, payload: object = {}, method: 'GET' | 'POST' | 'PUT' = 'POST') =>
    app.inject({ method, url, headers: { authorization: 'Bearer ' + who.token }, payload });
  return { app, call };
}

test('持ち主を移すと、受け取る側でも作れる人ならその場で移り、そうでなければ移管手続きで移る', async (t) => {
  const f = await fixture(), { app, call } = await served(f);
  t.after(async () => { await app.close(); await f.close(); });
  const owner = await f.person('Owner'), other = await f.person('Other');
  const team = await f.principals.create('Team', null, owner.actor.id), bot = await f.principals.create('Bot', null, owner.actor.id);
  const file = await f.keep(owner.actor, owner.actor.id, 'report.txt', 'value');
  const forTeam = await resealItem((await f.custody.read(owner.actor, file.id)).content, owner.keys, await f.custody.ownerRecipients(team.id), 2);
  const moved = await call(owner, '/api/resources/' + file.id + '/transfer', { to: team.id, version: file.version, content: forTeam });
  assert.equal(moved.statusCode, 200, moved.body);
  assert.equal(moved.json().ownerId, team.id);
  assert.equal((await f.resources.get(file.id)).owner_id, team.id);
  await assert.rejects(f.relations.transfer(other.actor, bot.id, other.actor.id), { code: 'forbidden' });
  const forOther = await resealItem((await f.custody.read(owner.actor, file.id)).content, owner.keys, await f.custody.ownerRecipients(other.actor.id), 3);
  const directDenied = await call(owner, '/api/resources/' + file.id + '/transfer', { to: other.actor.id, version: moved.json().version, content: forOther });
  assert.equal(directDenied.statusCode, 403, directDenied.body);
  const proposed = await call(owner, '/api/transfers', { kind: 'item', targetId: file.id, to: other.actor.id });
  assert.equal(proposed.statusCode, 201, proposed.body);
  assert.equal(proposed.json().state, 'pending');
  assert.equal((await f.resources.get(file.id)).owner_id, team.id);
  const accepted = await call(other, '/api/transfers/' + proposed.json().id + '/accept');
  assert.equal(accepted.statusCode, 200, accepted.body);
  assert.equal(accepted.json().state, 'accepted');
  const completed = await call(owner, '/api/transfers/' + proposed.json().id + '/complete', { kind: 'item', version: moved.json().version, content: forOther });
  assert.equal(completed.statusCode, 200, completed.body);
  assert.equal((await f.resources.get(file.id)).owner_id, other.actor.id);
  // Principal promotion requires target to already be a member.
  await f.relations.draw(owner.actor, { subjectId: other.actor.id, relation: 'member', objectId: bot.id });
  const passed = await call(owner, '/api/transfers', { kind: 'principal', targetId: bot.id, to: other.actor.id });
  assert.equal(passed.statusCode, 201, passed.body);
  assert.equal((await f.principals.get(bot.id)).owner_id, owner.actor.id);
  assert.equal((await call(other, '/api/transfers/' + passed.json().id + '/accept')).json().state, 'accepted');
  assert.equal((await call(owner, '/api/transfers/' + passed.json().id + '/complete', { kind: 'principal', contents: {} })).statusCode, 200);
  assert.equal((await f.principals.get(bot.id)).owner_id, other.actor.id);
});

test('承諾までに譲る権限を失っていると、完了しても移さない', async (t) => {
  const f = await fixture(), { app, call } = await served(f);
  t.after(async () => { await app.close(); await f.close(); });
  const owner = await f.person('Owner'), helper = await f.person('Helper'), other = await f.person('Other');
  const file = await f.keep(owner.actor, owner.actor.id, 'report.txt', 'value');
  const role = { subjectId: helper.actor.id, relation: 'member', objectId: owner.actor.id };
  await f.relations.draw(owner.actor, role);
  const proposed = await call(helper, '/api/transfers', { kind: 'item', targetId: file.id, to: other.actor.id });
  assert.equal(proposed.statusCode, 201, proposed.body);
  assert.equal((await call(other, '/api/transfers/' + proposed.json().id + '/accept')).statusCode, 200);
  await f.relations.erase(owner.actor, role);
  const content = await resealItem((await f.custody.read(owner.actor, file.id)).content, owner.keys, await f.custody.ownerRecipients(other.actor.id), 2);
  const completed = await call(helper, '/api/transfers/' + proposed.json().id + '/complete', { kind: 'item', version: file.version, content });
  assert.equal(completed.statusCode, 403, completed.body);
  assert.equal((await f.resources.get(file.id)).owner_id, owner.actor.id);
});

test('開始した鍵が取り消されると、その権限による所有者の変更を拒否する', async (t) => {
  const f = await fixture(), { app, call } = await served(f);
  t.after(async () => { await app.close(); await f.close(); });
  const owner = await f.person('Owner'), other = await f.person('Other');
  const file = await f.keep(owner.actor, owner.actor.id, 'report.txt', 'value');
  const second = await f.authentication.issueKey(owner.actor.id, 'Second key');
  const proposed = await call(second, '/api/transfers', { kind: 'item', targetId: file.id, to: other.actor.id });
  assert.equal(proposed.statusCode, 201, proposed.body);
  assert.equal((await call(other, '/api/transfers/' + proposed.json().id + '/accept')).statusCode, 200);
  await f.authentication.removeCredential(owner.actor, owner.actor.id, second.credential.id);
  const content = await resealItem((await f.custody.read(owner.actor, file.id)).content, owner.keys, await f.custody.ownerRecipients(other.actor.id), 2);
  assert.equal((await call(second, '/api/transfers/' + proposed.json().id + '/complete', { kind: 'item', version: file.version, content })).statusCode, 401);
  assert.equal((await f.resources.get(file.id)).owner_id, owner.actor.id);
});

test('鍵で守られた項目は、受け取る側の承諾後に新しい持ち主向けに包んで完了すると保存される', async (t) => {
  const f = await fixture(), { app, call } = await served(f);
  t.after(async () => { await app.close(); await f.close(); });
  const owner = await f.person('Owner'), other = await f.person('Other');
  const row = await f.keep(owner.actor, owner.actor.id, 'Token', 'kept value');
  const proposed = await call(owner, '/api/transfers', { kind: 'item', targetId: row.id, to: other.actor.id });
  assert.equal(proposed.statusCode, 201, proposed.body);
  assert.equal((await f.resources.get(row.id)).owner_id, owner.actor.id);
  assert.equal((await call(other, '/api/transfers/' + proposed.json().id + '/accept')).json().state, 'accepted');
  const passed = await resealItem((await f.custody.read(owner.actor, row.id)).content, owner.keys, await f.custody.ownerRecipients(other.actor.id), 2);
  const completed = await call(owner, '/api/transfers/' + proposed.json().id + '/complete', { kind: 'item', version: row.version, content: passed });
  assert.equal(completed.statusCode, 200, completed.body);
  assert.equal((await f.resources.get(row.id)).owner_id, other.actor.id);
  assert.equal(decode(await openItemValue((await f.custody.read(other.actor, row.id)).content, other.keys)),
    'kept value');
});
