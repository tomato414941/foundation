import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { flowFixture, jsonResponse } from './flow-support.js';
import { CustodyClient, proposeTransfer } from '../shared/client.js';
import { openItemValue, sealItemValue, sealPart } from './support.js';
import { contentLimit, openValue, resealItem } from '../shared/custody.js';
import type { SealedItemValue } from '../shared/custody.js';
import type { DeviceKeys } from '../shared/client.js';
import { decode, encode, newIdentityKeys, publicPart } from '../shared/encryption.js';
import { Resource, TransferView, listOf } from '../shared/contracts.js';
import type { Database } from '../server/database.js';

const openAll = async (content: SealedItemValue, keys: DeviceKeys) =>
  Promise.all(content.values.map(value => openValue(content, value.name, keys.privateKey, keys.publicKey)));

async function resetKeys(db: Database, principalId: string) {
  const keys = await newIdentityKeys(), publicKey = publicPart(keys.encryption);
  await db.pool.query('UPDATE principals SET public_key=$2 WHERE id=$1', [principalId, JSON.stringify(publicKey)]);
  return { publicKey, privateKey: keys.encryption };
}

test('2段階移管: 承諾前は暗号文を一切送信・保存せず、承諾後に送信者が完了して所有者を移す', async t => {
  const f = await flowFixture(); t.after(f.close);
  await f.relations.draw(f.stranger.actor, { subjectId: f.delegate.actor.id, relation: 'delegate', objectId: f.stranger.actor.id });
  const connection = await f.saveConnection({
    methodId: 'tailscale:api-access-token', name: 'Network connection',
    fields: { token: 'tskey-api-transfer-test' },
  });
  const app = await f.saveApp('github:oauth');

  for (const resource of [f.resource, connection, app]) {
    const previous = await f.client.read(resource.id), bytes = await openAll(previous.content, f.owner.keys);
    const proposed = await proposeTransfer(f.client.api, { kind: 'item', targetId: resource.id, to: f.stranger.actor.id });
    assert.equal(proposed.state, 'pending');
    assert.equal(proposed.kind, 'item');
    assert.equal(proposed.target.id, resource.id);
    assert.equal(proposed.canCancel, true);
    assert.equal(proposed.canComplete, false);
    assert.equal((await f.resources.get(resource.id)).owner_id, f.owner.actor.id);

    // Zero ciphertext in DB tables before acceptance.
    const dbRow = await f.db.one<Record<string, unknown>>('SELECT * FROM transfers WHERE id=$1', [proposed.id]);
    assert.ok(dbRow);
    assert.equal('content' in dbRow, false);
    assert.equal((await f.db.all('SELECT id FROM requests')).length, 0);

    // Recipients endpoint blocked before acceptance.
    await assert.rejects(f.client.api.json('/api/transfers/' + proposed.id + '/recipients'), { code: 'transfer_not_accepted' });

    // Third party gets 404.
    const thirdParty = await f.person('Outsider');
    await assert.rejects(f.api(thirdParty.token).json('/api/transfers/' + proposed.id), { status: 404 });

    // Stranger cannot read item before completion.
    await assert.rejects(f.custody.read(f.stranger.actor, resource.id), { code: 'forbidden' });

    // Recipient accepts.
    const accepted = await f.api(f.stranger.token).json('/api/transfers/' + proposed.id + '/accept', { method: 'POST', body: {} }, TransferView);
    assert.equal(accepted.state, 'accepted');
    assert.equal(accepted.canComplete, false);

    // Only sender can read recipients after acceptance.
    await assert.rejects(f.api(f.stranger.token).json('/api/transfers/' + proposed.id + '/recipients'), { status: 403 });
    const senderView = await f.client.api.json('/api/transfers/' + proposed.id, {}, TransferView);
    assert.equal(senderView.canComplete, true);

    // Sender completes transfer.
    const completed = await f.client.completeTransfer(senderView);
    assert.equal(completed.transfer.state, 'completed');
    assert.equal((await f.resources.get(resource.id)).owner_id, f.stranger.actor.id);

    const transferred = await f.custody.read(f.stranger.actor, resource.id);
    assert.deepEqual(await openAll(transferred.content, f.stranger.keys), bytes);
    assert.deepEqual(transferred.content.metadata, previous.content.metadata);
    await assert.rejects(f.custody.read(f.owner.actor, resource.id), { code: 'forbidden' });
    assert.deepEqual(await openAll((await f.custody.read(f.delegate.actor, resource.id)).content, f.delegate.keys), bytes);
  }
});

test('旧 GET /api/resources/:id/transfer-recipients エンドポイントは削除されて404を返す', async t => {
  const f = await flowFixture(); t.after(f.close);
  const res = await f.app.inject({
    method: 'GET',
    url: '/api/resources/' + f.resource.id + '/transfer-recipients?to=' + f.stranger.actor.id,
    headers: { authorization: 'Bearer ' + f.owner.token },
  });
  assert.equal(res.statusCode, 404);
});

for (const action of ['decline', 'cancel'] as const)
  test('移管を' + (action === 'decline' ? '断る' : '取り消す') + 'と現在の所有者と内容を保ち、以降の操作を拒否する', async t => {
    const f = await flowFixture(); t.after(f.close);
    const proposed = await proposeTransfer(f.client.api, { kind: 'item', targetId: f.resource.id, to: f.stranger.actor.id });
    const stopped = await f.api(action === 'decline' ? f.stranger.token : f.owner.token).json(
      '/api/transfers/' + proposed.id + '/' + action, { method: 'POST', body: {} }, TransferView);
    assert.equal(stopped.state, action === 'decline' ? 'declined' : 'cancelled');
    await assert.rejects(f.api(f.stranger.token).json('/api/transfers/' + proposed.id + '/accept', { method: 'POST', body: {} }), { code: 'transfer_ended' });
    await assert.rejects(f.client.api.json('/api/transfers/' + proposed.id + '/recipients'), { code: 'transfer_ended' });
    assert.equal((await f.resources.get(f.resource.id)).owner_id, f.owner.actor.id);
    assert.equal(await f.openValue(f.resource.id), 'confidential-value');
  });

test('期限切れの移管は expireAll / 遅延期限切れで終了し完了できない', async t => {
  const f = await flowFixture(); t.after(f.close);
  const proposed = await proposeTransfer(f.client.api, { kind: 'item', targetId: f.resource.id, to: f.stranger.actor.id });
  await f.db.pool.query("UPDATE transfers SET expires_at = now() - interval '1 minute' WHERE id=$1", [proposed.id]);
  const viewed = await f.client.api.json('/api/transfers/' + proposed.id, {}, TransferView);
  assert.equal(viewed.state, 'expired');
  await assert.rejects(f.api(f.stranger.token).json('/api/transfers/' + proposed.id + '/accept', { method: 'POST', body: {} }), { code: 'transfer_ended' });

  // Also test worker expireAll().
  const second = await proposeTransfer(f.client.api, { kind: 'item', targetId: f.resource.id, to: f.stranger.actor.id });
  await f.db.pool.query("UPDATE transfers SET expires_at = now() - interval '1 minute' WHERE id=$1", [second.id]);
  await f.transfers.expireAll();
  const row = await f.db.one<{ state: string }>('SELECT state FROM transfers WHERE id=$1', [second.id]);
  assert.equal(row?.state, 'expired');
});

test('承諾後に受け取り先の鍵が作り直された場合、古い鍵での完了は失敗し、新しい鍵で再試行すると成功する', async t => {
  const f = await flowFixture(); t.after(f.close);
  const proposed = await proposeTransfer(f.client.api, { kind: 'item', targetId: f.resource.id, to: f.stranger.actor.id });
  await f.api(f.stranger.token).json('/api/transfers/' + proposed.id + '/accept', { method: 'POST', body: {} }, TransferView);
  const previous = await f.client.read(f.resource.id);
  const staleContent = await resealItem(previous.content, f.owner.keys, [f.stranger.keys], previous.content.revision + 1);
  const renewed = await resetKeys(f.db, f.stranger.actor.id);

  // Stale recipients rejected.
  await assert.rejects(f.client.api.json('/api/transfers/' + proposed.id + '/complete', {
    method: 'POST', body: { kind: 'item', version: previous.version, content: staleContent },
  }), { code: 'recipients_changed' });
  assert.equal((await f.resources.get(f.resource.id)).owner_id, f.owner.actor.id);

  // Retry with fresh recipients succeeds.
  const senderView = await f.client.api.json('/api/transfers/' + proposed.id, {}, TransferView);
  const done = await f.client.completeTransfer(senderView);
  assert.equal(done.transfer.state, 'completed');
  const received = await f.custody.read(f.stranger.actor, f.resource.id);
  assert.equal(decode(await openItemValue(received.content, renewed)), 'confidential-value');
});

test('承諾後にアイテムが編集された場合、古いversionでの完了はchangedで失敗し、最新内容で再試行できる', async t => {
  const f = await flowFixture(); t.after(f.close);
  const proposed = await proposeTransfer(f.client.api, { kind: 'item', targetId: f.resource.id, to: f.stranger.actor.id });
  await f.api(f.stranger.token).json('/api/transfers/' + proposed.id + '/accept', { method: 'POST', body: {} }, TransferView);
  const previous = await f.client.read(f.resource.id);
  await f.keepValue(f.resource.name, 'updated while accepted', { id: f.resource.id, previous });

  const staleContent = await resealItem(previous.content, f.owner.keys, [f.stranger.keys], previous.content.revision + 1);
  await assert.rejects(f.client.api.json('/api/transfers/' + proposed.id + '/complete', {
    method: 'POST', body: { kind: 'item', version: previous.version, content: staleContent },
  }), { code: 'changed' });
  assert.equal((await f.resources.get(f.resource.id)).owner_id, f.owner.actor.id);

  // Re-reading and completing with updated version/content succeeds.
  const senderView = await f.client.api.json('/api/transfers/' + proposed.id, {}, TransferView);
  await f.client.completeTransfer(senderView);
  const received = await f.custody.read(f.stranger.actor, f.resource.id);
  assert.equal(decode(await openItemValue(received.content, f.stranger.keys)), 'updated while accepted');
});

test('送信者の権限や鍵が完了前に取り消されると完了を拒否し現在の所有者を保つ', async t => {
  const f = await flowFixture(); t.after(f.close);
  const credential = await f.authentication.issueKey(f.owner.actor.id, 'Transfer device');
  const client = new CustodyClient(f.api(credential.token), f.config.origin, f.owner.actor.id, f.owner.keys);
  const proposed = await proposeTransfer(client.api, { kind: 'item', targetId: f.resource.id, to: f.stranger.actor.id });
  await f.api(f.stranger.token).json('/api/transfers/' + proposed.id + '/accept', { method: 'POST', body: {} });
  await f.authentication.removeCredential(f.owner.actor, f.owner.actor.id, credential.credential.id);
  const res = await f.app.inject({
    method: 'POST', url: '/api/transfers/' + proposed.id + '/complete',
    headers: { authorization: 'Bearer ' + credential.token }, payload: {},
  });
  assert.equal(res.statusCode, 401);
  assert.equal((await f.resources.get(f.resource.id)).owner_id, f.owner.actor.id);
});

test('同一管理者内の移管は直接エンドポイントで行い、standsを持たないdelegateは拒否される', async t => {
  const f = await flowFixture(); t.after(f.close);
  const recipient = await f.principals.create('Owned recipient', null, f.owner.actor.id);

  // Same-controller via /api/transfers is rejected with same_controller_transfer.
  await assert.rejects(proposeTransfer(f.client.api, { kind: 'item', targetId: f.resource.id, to: recipient.id }),
    { code: 'same_controller_transfer' });

  // Self-transfer rejected with same_owner.
  await assert.rejects(proposeTransfer(f.client.api, { kind: 'item', targetId: f.resource.id, to: f.owner.actor.id }),
    { code: 'same_owner' });

  // Direct transfer to owned principal succeeds immediately.
  const received = await f.client.transferItemSameController(f.resource, recipient.id);
  assert.equal(received.id, f.resource.id);
  assert.equal(received.ownerId, recipient.id);
  assert.equal(received.version, f.resource.version + 1);
  assert.equal(await f.openValue(f.resource.id), 'confidential-value');

  // Delegate on stranger has create_item (create) on stranger, NOT stands!
  // So owner (who has delegate on stranger) MUST NOT be allowed to directly transfer to stranger.
  await f.relations.draw(f.stranger.actor, { subjectId: f.owner.actor.id, relation: 'delegate', objectId: f.stranger.actor.id });
  const current = await f.client.read(f.resource.id);
  const content = await sealItemValue('confidential-value', await f.custody.ownerRecipients(f.stranger.actor.id), current.content.revision + 1);
  await assert.rejects(f.client.api.json('/api/resources/' + f.resource.id + '/transfer', {
    method: 'POST', body: { to: f.stranger.actor.id, version: current.version, content },
  }), { code: 'forbidden' });
});

test('管理された接続（managed）は他者への移管を禁止し、同一管理者内のみ条件を満たせば移管できる', async t => {
  const f = await flowFixture(() => jsonResponse({ access_token: 'tok-1', refresh_token: 'ref-1', expires_in: 3600 }));
  t.after(f.close);
  const app = await f.saveApp('github:oauth');
  // Create a managed connection referencing app.
  const connId = randomUUID();
  const connMeta = {
    kind: 'managed', state: 'ready', methodId: 'github:oauth', methodKind: 'oauth',
    generation: randomUUID(), appId: app.id, accountId: null, accountVerified: false,
    scopes: ['repo'], scopesStatus: 'reported', outputs: ['GITHUB_TOKEN'],
  };
  const ownerRecipients = await f.custody.ownerRecipients(f.owner.actor.id);
  const connContent = await sealPart('connection', '{"accessToken":"tok"}', ownerRecipients, 1, connMeta);
  const connRes = await f.custody.put(f.owner.actor, { id: connId, name: 'GitHub OAuth', ownerId: f.owner.actor.id, content: connContent });

  // Cross-party transfer of managed connection is forbidden.
  await assert.rejects(proposeTransfer(f.client.api, { kind: 'item', targetId: connRes.id, to: f.stranger.actor.id }),
    { code: 'managed_connection_transfer_forbidden' });

  // Create destination principal owned by owner, with a delegate who does NOT have access to app.
  const team = await f.principals.create('Team', null, f.owner.actor.id);
  const member = await f.person('Team Member');
  await f.relations.draw(f.owner.actor, { subjectId: member.actor.id, relation: 'member', objectId: team.id });

  // Transfer fails with application_access_required because member lacks reveal/key on app.
  await assert.rejects(f.client.transferItemSameController(connRes, team.id), { code: 'application_access_required' });

  // Share app with member and reseal app for member.
  await f.relations.draw(f.owner.actor, { subjectId: member.actor.id, relation: 'revealer', objectId: app.id });
  const appCur = await f.client.read(app.id);
  const appRecs = await f.custody.recipients(await f.resources.get(app.id));
  await f.custody.put(f.owner.actor, {
    id: app.id, name: app.name, ownerId: app.ownerId, version: appCur.version,
    content: await resealItem(appCur.content, f.owner.keys, appRecs, appCur.content.revision + 1),
  });

  // Active connection_operation blocks transfer with connection_busy.
  const opId = randomUUID();
  await f.db.pool.query(
    `INSERT INTO connection_operations(id,resource_id,renewer_id,expected_revision,state) VALUES($1,$2,$3,1,'prepared')`,
    [opId, connRes.id, f.owner.actor.id],
  );
  await assert.rejects(f.client.transferItemSameController(connRes, team.id), { code: 'connection_busy' });
  await f.db.pool.query('DELETE FROM connection_operations WHERE id=$1', [opId]);

  // Non-ready state blocks transfer with reconnect_required.
  await f.db.pool.query(`UPDATE resources SET data=jsonb_set(data,'{connection,state}','"reconnect"') WHERE id=$1`, [connRes.id]);
  await assert.rejects(f.client.transferItemSameController(connRes, team.id), { code: 'reconnect_required' });
  await f.db.pool.query(`UPDATE resources SET data=jsonb_set(data,'{connection,state}','"ready"') WHERE id=$1`, [connRes.id]);

  // Now same-controller transfer of managed connection succeeds!
  const moved = await f.client.transferItemSameController(connRes, team.id);
  assert.equal(moved.ownerId, team.id);

  // Stale revision or revoked holder is rejected by ConnectionOperations.prepare().
  await assert.rejects(f.connectionOperations.prepare(f.owner.actor, randomUUID(), connRes.id, 1), { code: 'changed' });
  await assert.rejects(f.connectionOperations.prepare(f.delegate.actor, randomUUID(), connRes.id, 2), { code: 'forbidden' });
});

test('接続が参照しているアプリを移管して参照元の利用者がrevealを失う場合はin_useで拒否する', async t => {
  const f = await flowFixture(); t.after(f.close);
  const app = await f.saveApp('github:oauth');
  const connId = randomUUID();
  const connMeta = {
    kind: 'managed', state: 'ready', methodId: 'github:oauth', methodKind: 'oauth',
    generation: randomUUID(), appId: app.id, accountId: null, accountVerified: false,
    scopes: [], scopesStatus: 'unknown', outputs: ['GITHUB_TOKEN'],
  };
  const ownerRecipients = await f.custody.ownerRecipients(f.owner.actor.id);
  await f.custody.put(f.owner.actor, {
    id: connId, name: 'GH', ownerId: f.owner.actor.id,
    content: await sealPart('connection', '{"accessToken":"tok"}', ownerRecipients, 1, connMeta),
  });
  await assert.rejects(proposeTransfer(f.client.api, { kind: 'item', targetId: app.id, to: f.stranger.actor.id }),
    { code: 'in_use' });
});

test('移管時のエンベロープ不変性: 値の内容や分離ファイルを改変した封入はcontent_changedで拒否し、保留中差し替えは解放する', async t => {
  const f = await flowFixture(); t.after(f.close);
  const team = await f.principals.create('Team', null, f.owner.actor.id);
  const current = await f.client.read(f.resource.id);
  const teamRecipients = await f.custody.ownerRecipients(team.id);

  // Tampered inline ciphertext / plaintext rejected.
  const tampered = await sealItemValue('tampered-different-value', teamRecipients, current.content.revision + 1);
  await assert.rejects(f.client.api.json('/api/resources/' + f.resource.id + '/transfer', {
    method: 'POST', body: { to: team.id, version: current.version, content: tampered },
  }), { code: 'content_changed' });

  // Kept-apart file value: tampering content.id is rejected, pending replacement is released on transfer, genuine transfer preserves bytes.
  const fileBytes = Buffer.alloc(contentLimit + 10, 0x61);
  const fileItem = await f.client.saveItem({ id: randomUUID(), ownerId: f.owner.actor.id }, 'large.bin',
    [{ name: 'value', hidden: true, bytes: fileBytes }]);
  const fileCur = await f.client.read(fileItem.id);
  const apartOrig = fileCur.content.values[0]!.sealed;
  assert.ok('content' in apartOrig);
  const fileResealed = await resealItem(fileCur.content, f.owner.keys, teamRecipients, fileCur.content.revision + 1);
  const tamperedFile = structuredClone(fileResealed);
  const apartSealed = tamperedFile.values[0]!.sealed;
  assert.ok('content' in apartSealed);
  apartSealed.content.id = randomUUID();
  await assert.rejects(f.client.api.json('/api/resources/' + fileItem.id + '/transfer', {
    method: 'POST', body: { to: team.id, version: fileCur.version, content: tamperedFile },
  }), { code: 'content_changed' });

  const pending = await f.contents.create(f.owner.actor, apartOrig.content.id);
  const movedFile = await f.client.transferItemSameController(fileItem, team.id);
  assert.equal(movedFile.ownerId, team.id);
  const row = await f.db.one<{ released_at: Date | null }>('SELECT released_at FROM value_contents WHERE id=$1', [pending.id]);
  assert.ok(row?.released_at, 'pending replacement should be released on transfer');
  const reopened = await f.client.value((await f.client.read(fileItem.id)).content, 'value');
  assert.deepEqual(Buffer.from(reopened), fileBytes);
});

test('プリンシパル移管: 同一管理者内は再帰的に配下を封じ直し、余分なキーや循環を拒否する', async t => {
  const f = await flowFixture(); t.after(f.close);
  const parent = await f.principals.create('Parent', null, f.owner.actor.id);
  const child = await f.principals.create('Child', null, parent.id);
  const dest = await f.principals.create('Dest', null, f.owner.actor.id);
  const destMember = await f.person('Dest member');
  await f.relations.draw(f.owner.actor, { subjectId: destMember.actor.id, relation: 'member', objectId: dest.id });
  const childItem = await f.client.saveItem({ id: randomUUID(), ownerId: child.id }, 'Nested secret',
    [{ name: 'value', hidden: true, bytes: encode('nested-value') }]);

  // GET /api/principals/:id/transfer-recipients requires stands on to.
  await assert.rejects(f.client.api.json('/api/principals/' + parent.id + '/transfer-recipients?to=' + f.stranger.actor.id),
    { status: 403 });

  // Cycle rejected.
  await assert.rejects(f.client.api.json('/api/principals/' + parent.id + '/transfer', {
    method: 'POST', body: { to: child.id, contents: {} },
  }), { code: 'relation_cycle' });

  // Fetch recipients includes nested child's item!
  const recs = await f.client.api.json<{ items: Array<{ id: string; recipients: Array<{ publicKey: JsonWebKey }> }> }>(
    '/api/principals/' + parent.id + '/transfer-recipients?to=' + dest.id);
  assert.ok(recs.items.some(item => item.id === childItem.id));

  // Extra unexpected key in contents is rejected.
  const nestedRead = await f.client.read(childItem.id);
  const resealedNested = await resealItem(nestedRead.content, f.owner.keys, recs.items.find(i => i.id === childItem.id)!.recipients, nestedRead.content.revision + 1);
  const update = { version: nestedRead.version, content: resealedNested };
  await assert.rejects(f.client.api.json('/api/principals/' + parent.id + '/transfer', {
    method: 'POST', body: { to: dest.id, contents: { [childItem.id]: update, [randomUUID()]: update } },
  }), { code: 'unexpected_content' });

  // Valid same-controller principal transfer succeeds.
  await f.client.api.json('/api/principals/' + parent.id + '/transfer', {
    method: 'POST', body: { to: dest.id, contents: { [childItem.id]: update } },
  });
  assert.equal((await f.principals.get(parent.id)).owner_id, dest.id);
  assert.equal(await f.openValue(childItem.id), 'nested-value');
  assert.equal(decode(await openItemValue((await f.custody.read(destMember.actor, childItem.id)).content, destMember.keys)), 'nested-value');
});

test('他者へのプリンシパル移管は既存メンバーの昇格のみ許可し、完了後に旧所有者の鍵を外す', async t => {
  const f = await flowFixture(); t.after(f.close);
  const team = await f.principals.create('Team', null, f.owner.actor.id);
  const teamItem = await f.client.saveItem({ id: randomUUID(), ownerId: team.id }, 'Team secret',
    [{ name: 'value', hidden: true, bytes: encode('team-secret-value') }]);

  // Non-member rejected with member_required.
  await assert.rejects(proposeTransfer(f.client.api, { kind: 'principal', targetId: team.id, to: f.stranger.actor.id }),
    { code: 'member_required' });

  // Add stranger as member and reseal teamItem so stranger can open it.
  await f.relations.draw(f.owner.actor, { subjectId: f.stranger.actor.id, relation: 'member', objectId: team.id });
  const cur = await f.client.read(teamItem.id);
  await f.custody.put(f.owner.actor, {
    id: teamItem.id, name: teamItem.name, ownerId: team.id, version: cur.version,
    content: await resealItem(cur.content, f.owner.keys, await f.custody.recipients(await f.resources.get(teamItem.id)), cur.content.revision + 1),
  });

  // Propose -> accept -> complete.
  const proposed = await proposeTransfer(f.client.api, { kind: 'principal', targetId: team.id, to: f.stranger.actor.id });
  assert.equal(proposed.state, 'pending');
  assert.equal(proposed.kind, 'principal');

  await f.api(f.stranger.token).json('/api/transfers/' + proposed.id + '/accept', { method: 'POST', body: {} }, TransferView);
  const senderView = await f.client.api.json('/api/transfers/' + proposed.id, {}, TransferView);
  const completed = await f.client.completeTransfer(senderView);
  assert.equal(completed.transfer.state, 'completed');

  assert.equal((await f.principals.get(team.id)).owner_id, f.stranger.actor.id);
  // Stranger still opens teamItem, old owner no longer has access.
  const received = await f.custody.read(f.stranger.actor, teamItem.id);
  assert.equal(decode(await openItemValue(received.content, f.stranger.keys)), 'team-secret-value');
  await assert.rejects(f.custody.read(f.owner.actor, teamItem.id), { code: 'forbidden' });

  // List transfers returns it for both sender and recipient.
  const listed = await f.client.api.json('/api/transfers', {}, listOf(TransferView));
  assert.ok(listed.items.some(item => item.id === proposed.id && item.state === 'completed'));
});

test('内容を保存すると現在の所有者を保ち値を更新する', async t => {
  const f = await flowFixture(); t.after(f.close);
  const previous = await f.client.read(f.resource.id);
  const content = await sealItemValue('confidential-value', [f.stranger.keys], previous.content.revision + 1);
  await assert.rejects(f.api(f.owner.token).json('/api/resources/' + f.resource.id + '/custody', {
    method: 'PUT',
    body: { id: f.resource.id, name: f.resource.name, ownerId: f.stranger.actor.id, version: previous.version, content },
  }), { code: 'transfer_required' });
  await f.keepValue(f.resource.name, 'updated by its owner', { id: f.resource.id, previous });
  assert.equal((await f.resources.get(f.resource.id)).owner_id, f.owner.actor.id);
  assert.equal(await f.openValue(f.resource.id), 'updated by its owner');
});
