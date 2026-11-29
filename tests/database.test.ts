import test from 'node:test';
import { randomUUID } from 'node:crypto';
import assert from 'node:assert/strict';
import { enroll, fixture, openItemValue } from './support.js';
import { createContext } from '../server/context.js';
import { Accounts } from '../server/accounts.js';
import { hash } from '../shared/digest.js';
import { resealItem } from '../shared/custody.js';
import { decode } from '../shared/encryption.js';
import { ObjectResource } from '../shared/contracts.js';
import { MemoryObjects } from './fakes.js';

test('空のDBでは起動せず、移行コマンドで準備したDBで起動し、移行し直してもアカウントを保つ', async t => {
  const f = await fixture(); t.after(f.close);
  const schema = (await f.db.one<{ schema: string }>('SELECT current_schema() AS schema'))!.schema;
  await f.db.pool.query(`DROP SCHEMA "${schema}" CASCADE`);
  await f.db.pool.query(`CREATE SCHEMA "${schema}"`);
  await assert.rejects(createContext(f.config, { db: f.db, mailer: f.mailer }), /npm run migrate/);
  const prepared = await createContext(f.config, { db: f.db, mailer: f.mailer }, { migrate: true });
  const person = await enroll(prepared.authentication, 'Retained account');
  await createContext(f.config, { db: f.db, mailer: f.mailer }, { migrate: true });
  const restarted = await createContext(f.config, { db: f.db, mailer: f.mailer });
  const actor = (await restarted.authentication.authenticate(person.token))!;
  assert.equal((await restarted.principals.get(actor.id)).name, 'Retained account');
});

test('Foundationの移行で準備していない使用中のDBは移行を断る', async t => {
  const f = await fixture(); t.after(f.close);
  await f.db.pool.query('DROP TABLE schema_migrations');
  await assert.rejects(f.db.migrate(f.config), /not prepared by Foundation migrations/);
});

test('移行で過去の依頼と実行結果を保ち、確認待ちの単独依頼は元のリンクで承認する', async t => {
  const f = await fixture(); t.after(f.close);
  const sender = await f.person('Sender'), receiver = await f.person('Receiver');
  const to = receiver.actor.id;
  const operation = (name: string) => ({ name: 'principal.create', input: { ownerId: '$approver', name }, inputs: [] });
  const single = operation('Pending project');
  const fingerprint = await hash({ operations: [single], to, message: '', expiresInMinutes: 30, invitation: false });
  await f.db.pool.query(`DELETE FROM schema_migrations WHERE name='018-single-request-operation';
    ALTER TABLE requests RENAME COLUMN operation_record TO record;
    ALTER TABLE operations DROP CONSTRAINT operations_request_id_key, ADD COLUMN position integer;
    ALTER TABLE operations ADD UNIQUE(request_id,position)`);
  const legacy = async (operations: ReturnType<typeof operation>[], state: string, submission: string | null = null) => {
    const id = randomUUID();
    const record = await f.vault.encrypt({ creatorActor: sender.actor, operations, submission }, 'request:' + id);
    await f.db.pool.query(`INSERT INTO requests(id,from_id,to_id,owner_id,state,record,expires_at,answered_at,answered_by)
      VALUES($1,$2,$3,$3,$4,$5,now()+interval '1 day',CASE WHEN $4='approved' THEN now() END,
        CASE WHEN $4='approved' THEN $3::uuid END)`, [id, sender.actor.id, to, state, record]);
    return id;
  };
  const pending = await legacy([single], 'pending', fingerprint);
  const archived = await legacy([operation('First project'), operation('Second project')], 'approved');
  const unfinished = await legacy([operation('Other project'), operation('Last project')], 'pending');
  const made = [];
  for (const [position, name] of ['First project', 'Second project'].entries()) {
    const id = randomUUID(), result = { id: randomUUID(), name };
    const snapshot = { actor: { id: to, approvalId: archived, approvalIndex: position }, input: { ownerId: to, name },
      result, proof: null, continuation: null, inFlight: false, submission: null };
    await f.db.pool.query(`INSERT INTO operations(id,request_id,position,owner_id,actor_id,name,state,record)
      VALUES($1,$2,$3,$4,$4,'principal.create','succeeded',$5)`,
    [id, archived, position, to, await f.vault.encrypt(snapshot, 'operation:' + id)]);
    made.push({ id, result });
  }
  await assert.rejects(f.db.migrate(f.config), /outstanding multi-operation request/);
  await f.db.pool.query("UPDATE requests SET expires_at=now()-interval '1 second' WHERE id=$1", [unfinished]);
  await f.db.migrate(f.config);
  await f.db.migrate(f.config);
  const c = await createContext(f.config, { db: f.db });
  const history = (await c.requests.list(sender.actor)).items;
  assert.equal(history.length, 5);
  const expired = history.filter(row => row.state === 'expired');
  assert.deepEqual(expired.map(row => row.operation.input.name).sort(), ['Last project', 'Other project']);
  assert.ok(expired.every(row => row.performed === null));
  assert.equal((await c.requests.get(sender.actor, archived)).operation.input.name, 'First project');
  for (const item of made) {
    const past = await c.operations.get(receiver.actor, item.id);
    const approval = await c.requests.get(sender.actor, past.requestId!);
    assert.equal(approval.state, 'approved');
    assert.equal(approval.operation.input.name, item.result.name);
    assert.deepEqual(approval.performed, { id: item.id, state: 'succeeded' });
    assert.deepEqual(past.result, item.result);
  }
  const replay = await c.requests.create(sender.actor, { id: pending, to, operation: single });
  assert.equal(replay.id, pending); assert.equal(replay.state, 'pending');
  const approved = await c.requests.approve(receiver.actor, pending);
  assert.equal(approved.performed?.state, 'succeeded');
  const entries = [];
  for await (const line of new Accounts(c).export(receiver.actor, to)) entries.push(JSON.parse(line));
  const exported = entries.find(entry => entry.request?.id === pending).request;
  assert.equal(exported.operation.input.name, 'Pending project');
  assert.equal(entries.find(entry => entry.operation?.id === exported.performed.id).operation.requestId, pending);
});

test('移行で変数を値が1つのアイテムにし、封じた内容を開けるまま保ち、保存の記録と確認待ちの依頼もアイテムの保存にする', async t => {
  const f = await fixture(); t.after(f.close);
  const owner = await f.person('Owner'), sender = await f.person('Sender');
  const kept = await f.keep(owner.actor, owner.actor.id, 'Kept value', 'kept-value');
  // The database as it was before: the value is a variable, sealed as one document, which says its size itself.
  await f.db.pool.query(`DELETE FROM schema_migrations WHERE name='019-items';
    ALTER TABLE resources DROP CONSTRAINT resources_kind_check;
    UPDATE resource_custody SET content=jsonb_build_object('revision',content->'revision','updatedAt',content->'updatedAt',
      'metadata',jsonb_build_object('bytes',999),'sealed',content->'values'->0->'sealed');
    UPDATE resources SET kind='variable',data=jsonb_build_object('bytes',999) WHERE kind='item';
    ALTER TABLE resources ADD CONSTRAINT resources_kind_check
      CHECK (kind IN ('variable','connection','service','method','app','object'))`);
  const saved = randomUUID(), asked = randomUUID();
  const view = { id: kept.id, ownerId: owner.actor.id, kind: 'variable', name: 'Kept value', data: { bytes: 999 }, version: 1,
    createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(), permissions: ['read'] };
  await f.db.pool.query(`INSERT INTO operations(id,owner_id,actor_id,name,state,record) VALUES($1,$2,$2,'variable.save','succeeded',$3)`,
    [saved, owner.actor.id, await f.vault.encrypt({ actor: owner.actor, input: { ownerId: owner.actor.id, name: 'Kept value' },
      result: view, proof: null, continuation: null, inFlight: false, submission: null }, 'operation:' + saved)]);
  await f.db.pool.query(`INSERT INTO requests(id,from_id,to_id,owner_id,state,operation_record,expires_at)
    VALUES($1,$2,$3,$3,'pending',$4,now()+interval '1 day')`, [asked, sender.actor.id, owner.actor.id,
    await f.vault.encrypt({ creatorActor: sender.actor, submission: null, operation: { name: 'variable.save',
      input: { ownerId: owner.actor.id, name: 'Asked value', value: '' },
      inputs: [{ pointer: '/value', label: 'Token', secret: true, multiline: false }] } }, 'request:' + asked)]);
  await f.db.migrate(f.config);
  await f.db.migrate(f.config);
  const c = await createContext(f.config, { db: f.db });
  const one = [{ name: 'value', hidden: true }], row = await c.resources.get(kept.id);
  assert.deepEqual((await c.resources.view(owner.actor, row)).data, { values: [{ ...one[0], bytes: 10 }] });
  const current = await c.custody.read(owner.actor, kept.id);
  assert.equal(decode(await openItemValue(current.content, owner.keys)), 'kept-value');
  // What it says of the value matches what is sealed, so its holder's device seals it again as it is.
  await c.custody.put(owner.actor, { id: kept.id, name: 'Kept value', kind: 'item', ownerId: owner.actor.id, version: current.version,
    content: await resealItem(current.content, owner.keys, await c.custody.recipients(row), current.content.revision + 1) });
  const past = await c.operations.get(owner.actor, saved);
  assert.deepEqual([past.name, past.input.values, (past.result as { kind: string }).kind], ['item.save', one, 'item']);
  const pending = await c.requests.get(sender.actor, asked);
  assert.deepEqual([pending.operation.name, pending.operation.input, pending.operation.inputs],
    ['item.save', { ownerId: owner.actor.id, name: 'Asked value', values: one }, []]);
});

test('移行で過去のファイル保存の結果を保ち、確認待ちのファイルも承認して保存できる', async t => {
  const f = await fixture(); t.after(f.close);
  const storage = new MemoryObjects();
  const c = await createContext(f.config, { db: f.db, mailer: f.mailer, storage });
  const sender = await f.person('Sender'), owner = await f.person('File owner');
  const id = randomUUID(), requestId = randomUUID(), bytes = Buffer.from('kept content');
  const input = { ownerId: owner.actor.id, name: 'kept.txt', contentType: 'text/plain' };
  const operation = { name: 'object.create', input: { ...input, bytes: bytes.toString('base64url') }, inputs: [] };
  const row = await c.objects.upload(owner.actor, input.ownerId, input.name, bytes, input.contentType);
  const result = await c.resources.view(owner.actor, row);
  const pending = await c.requests.create(sender.actor, { to: owner.actor.id,
    operation: { ...operation, input: { ...operation.input, name: 'pending.txt' } } });

  await f.db.pool.query("DELETE FROM schema_migrations WHERE name='020-upload-history'");
  await f.db.pool.query(`INSERT INTO requests(id,from_id,to_id,owner_id,state,operation_record,expires_at,answered_at,answered_by)
    VALUES($1,$2,$3,$3,'approved',$4,now()+interval '1 day',now(),$3)`, [requestId, sender.actor.id, owner.actor.id,
    await f.vault.encrypt({ creatorActor: sender.actor, operation, submission: null }, 'request:' + requestId)]);
  await f.db.pool.query(`INSERT INTO operations(id,request_id,owner_id,actor_id,name,state,record)
    VALUES($1,$2,$3,$3,$4,'succeeded',$5)`, [id, requestId, owner.actor.id, operation.name,
    await f.vault.encrypt({ actor: owner.actor, input: operation.input, result,
      proof: null, continuation: null, inFlight: false, submission: null }, 'operation:' + id)]);

  await f.db.migrate(f.config);
  await f.db.migrate(f.config);
  const past = await c.operations.get(owner.actor, id);
  assert.deepEqual(past.input, input);
  assert.deepEqual(past.result, result);
  const archived = await c.requests.get(sender.actor, requestId);
  assert.deepEqual(archived.operation.input, input);
  assert.deepEqual(archived.performed, { id, state: 'succeeded' });
  assert.deepEqual(Buffer.from(await c.objects.content(owner.actor, row)), bytes);

  const approved = await c.requests.approve(owner.actor, pending.id);
  assert.equal(approved.performed?.state, 'succeeded');
  const saved = ObjectResource.parse((await c.operations.get(owner.actor, approved.performed!.id)).result);
  assert.deepEqual(Buffer.from(await c.objects.content(owner.actor, await c.resources.get(saved.id))), bytes);
});
