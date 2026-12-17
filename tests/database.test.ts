import test from 'node:test';
import { randomUUID } from 'node:crypto';
import assert from 'node:assert/strict';
import { enroll, fixture, openItemValue } from './support.js';
import { createContext } from '../server/context.js';
import { Accounts } from '../server/accounts.js';
import { hash } from '../shared/digest.js';
import { openValue, resealItem } from '../shared/custody.js';
import { decode } from '../shared/encryption.js';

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
  await assert.rejects(f.db.migrate(f.config, f.bucket), /not prepared by Foundation migrations/);
});

test('移行で過去の依頼と実行結果を保ち、確認待ちの単独依頼は元のリンクで承認する', async t => {
  const f = await fixture(); t.after(f.close);
  const sender = await f.person('Sender'), receiver = await f.person('Receiver');
  const to = receiver.actor.id;
  const operation = (name: string) => ({ name: 'principal.create', input: { ownerId: '$approver', name }, inputs: [] });
  const single = operation('Pending project');
  const fingerprint = await hash({ operations: [single], to, message: '', expiresInMinutes: 30, invitation: false });
  await f.db.pool.query(`DELETE FROM schema_migrations WHERE name='018-single-request-operation';
    ALTER TABLE requests ADD COLUMN IF NOT EXISTS proposal jsonb;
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
  await assert.rejects(f.db.migrate(f.config, f.bucket), /outstanding multi-operation request/);
  await f.db.pool.query("UPDATE requests SET expires_at=now()-interval '1 second' WHERE id=$1", [unfinished]);
  await f.db.migrate(f.config, f.bucket);
  await f.db.migrate(f.config, f.bucket);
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
  await f.db.pool.query(`DELETE FROM schema_migrations WHERE name IN ('019-items','026-item-kinds');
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
  await f.db.migrate(f.config, f.bucket);
  await f.db.migrate(f.config, f.bucket);
  const c = await createContext(f.config, { db: f.db });
  const one = [{ name: 'value', hidden: true }], row = await c.resources.get(kept.id);
  assert.deepEqual((await c.resources.view(owner.actor, row)).data, { kind: 'values', values: [{ ...one[0], bytes: 10 }] });
  const current = await c.custody.read(owner.actor, kept.id);
  assert.equal(decode(await openItemValue(current.content, owner.keys)), 'kept-value');
  // What it says of the value matches what is sealed, so its holder's device seals it again as it is.
  await c.custody.put(owner.actor, { id: kept.id, name: 'Kept value', ownerId: owner.actor.id, version: current.version,
    content: await resealItem(current.content, owner.keys, await c.custody.recipients(row), current.content.revision + 1) });
  const past = await c.operations.get(owner.actor, saved);
  assert.deepEqual([past.name, past.input.values, (past.result as { kind: string }).kind], ['item.save', one, 'item']);
  const pending = await c.requests.get(sender.actor, asked);
  assert.deepEqual([pending.operation.name, pending.operation.input, pending.operation.inputs],
    ['item.save', { ownerId: owner.actor.id, name: 'Asked value', values: one }, []]);
});

test('接続とアプリをアイテムに移行しても、元の名前と暗号化した内容、更新・実行の記録、譲渡の依頼を保つ', async t => {
  const f = await fixture(); t.after(f.close);
  const owner = await f.person('Owner'), receiver = await f.person('Receiver');
  const heldLegacy = { state: 'ready', methodId: 'provider:oauth', methodKind: 'oauth', generation: randomUUID(), appId: null,
    accountId: 'account-1', accountVerified: true, scopes: ['read'], scopesStatus: 'reported', outputs: ['ACCESS_TOKEN'] };
  const held = { kind: 'managed', ...heldLegacy };
  const registered = { methodId: 'provider:oauth', clientId: 'client-1', generation: randomUUID() };
  const first = await f.keep(owner.actor, owner.actor.id, 'Account', 'first-tokens', 'connection', held),
    second = await f.keep(owner.actor, owner.actor.id, 'Account', 'second-tokens', 'connection', held),
    application = await f.keep(owner.actor, owner.actor.id, 'Client', 'client-secret', 'application', registered),
    plain = await f.keep(owner.actor, owner.actor.id, 'Account', 'plain-value');
  // The account a connection names is a label kept beside it, which its device gives when it saves it.
  await f.db.pool.query(`UPDATE resources SET data=jsonb_set(data,'{connection,account}','"person@example.test"') WHERE data ? 'connection'`);
  const before = (await f.custody.read(owner.actor, first.id)).content;
  const to = receiver.actor.id, transfers = [];
  for (const [item, part, state] of [[second, 'connection', 'pending'], [application, 'application', 'approved']] as const) {
    const id = randomUUID(), current = await f.custody.read(owner.actor, item.id);
    const resealed = await resealItem(current.content, owner.keys, [{ publicKey: receiver.keys.publicKey }], current.content.revision + 1);
    const metadata = part === 'connection' ? heldLegacy : registered;
    const input = { id: item.id, to, version: current.version, content: { revision: resealed.revision, updatedAt: resealed.updatedAt,
      metadata, sealed: resealed.values[0]!.sealed } };
    const operation = { name: 'resource.transfer', input, inputs: [] };
    const record = await f.vault.encrypt({ creatorActor: owner.actor, operation, submission: null }, 'request:' + id);
    await f.db.pool.query(`INSERT INTO requests(id,from_id,to_id,owner_id,state,operation_record,expires_at,answered_at,answered_by)
      VALUES($1,$2,$3,$3,$4,$5,now()+interval '1 day',CASE WHEN $4='approved' THEN now() END,
        CASE WHEN $4='approved' THEN $3::uuid END)`, [id, owner.actor.id, to, state, record]);
    if (state === 'approved') {
      const operationId = randomUUID(), snapshot = { actor: { ...owner.actor, agreedBy: to, approvalId: id }, input,
        result: null, proof: null, continuation: null, inFlight: false, submission: null };
      await f.db.pool.query(`INSERT INTO operations(id,request_id,owner_id,actor_id,name,state,record)
        VALUES($1,$2,$3,$3,$4,'stopped',$5)`, [operationId, id, owner.actor.id, operation.name,
        await f.vault.encrypt(snapshot, 'operation:' + operationId)]);
    }
    transfers.push({ id, itemId: item.id, part, state });
  }
  // The database as it was before: a connection and an application are kinds of their own, each sealed as one document
  // beside what was kept of it, and a token update that finished keeps what it sealed in that form.
  const renewal = randomUUID();
  await f.db.pool.query(`INSERT INTO connection_operations(id,resource_id,renewer_id,expected_revision,state,result)
    VALUES($1,$2,$3,1,'committed',$4)`, [renewal, first.id, owner.actor.id, JSON.stringify(before)]);
  await f.db.pool.query(`DELETE FROM schema_migrations WHERE name IN ('021-one-kind','022-names','026-item-kinds');
    ALTER TABLE resources DROP CONSTRAINT resources_kind_check;
    DROP INDEX resources_name;
    UPDATE connection_operations SET result=jsonb_build_object('revision',result->'revision','updatedAt',result->'updatedAt',
      'metadata',(result->'metadata'->'connection')-'kind','sealed',result->'values'->0->'sealed');
    UPDATE resource_custody c SET content=jsonb_build_object('revision',c.content->'revision','updatedAt',c.content->'updatedAt',
      'metadata',(c.content->'metadata'->(c.content->'values'->0->>'name'))-'kind','sealed',c.content->'values'->0->'sealed')
      FROM resources r WHERE r.id=c.resource_id AND (r.data ? 'connection' OR r.data ? 'application');
    UPDATE resource_custody c SET content=jsonb_set(c.content,'{metadata}',(c.content->'metadata')-'kind')
      FROM resources r WHERE r.id=c.resource_id AND NOT (r.data ? 'connection' OR r.data ? 'application');
    UPDATE resources SET kind=CASE WHEN data ? 'connection' THEN 'connection' ELSE 'app' END,
      data=coalesce((data->'connection')-'kind',data->'application') WHERE data ? 'connection' OR data ? 'application';
    UPDATE resources SET data=data-'kind' WHERE kind='item';
    ALTER TABLE resources ADD CONSTRAINT resources_kind_check CHECK (kind IN ('item','connection','service','method','app','object'));
    CREATE UNIQUE INDEX resources_name ON resources(owner_id,kind,name) WHERE kind <> 'connection'`);
  await f.db.pool.query('UPDATE resources SET name=$2 WHERE id=$1', [plain.id, application.name]);
  const saved = randomUUID(), connected = randomUUID(), shown = { ownerId: owner.actor.id, version: 1,
    createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(), permissions: ['read'] };
  const record = (result: unknown) => ({ actor: owner.actor, input: { ownerId: owner.actor.id }, result, proof: null, continuation: null,
    inFlight: false, submission: null });
  for (const [id, name, result] of [
    [saved, 'app.save', { ...shown, id: application.id, kind: 'app', name: 'Client', data: { ...registered, fields: {} } }],
    [connected, 'connection.authorize', { ...shown, id: first.id, kind: 'connection', name: 'Account',
      data: { ...heldLegacy, account: 'person@example.test', methodName: 'Provider', fields: {}, settings: [], services: [] } }],
  ] as const)
    await f.db.pool.query(`INSERT INTO operations(id,owner_id,actor_id,name,state,record) VALUES($1,$2,$2,$3,'succeeded',$4)`,
      [id, owner.actor.id, name, await f.vault.encrypt(record(result), 'operation:' + id)]);
  await f.db.migrate(f.config, f.bucket);
  await f.db.migrate(f.config, f.bucket);
  const c = await createContext(f.config, { db: f.db });
  const tokens = [{ name: 'connection', hidden: true, bytes: 12 }];
  const view = await c.resources.view(owner.actor, await c.resources.get(first.id));
  assert.equal(view.kind, 'item');
  if (view.kind !== 'item' || view.data.kind !== 'connection' || view.data.connection.kind !== 'managed') return;
  assert.deepEqual([view.data.values, view.data.connection.account, view.data.connection.methodId, view.data.connection.scopes],
    [tokens, 'person@example.test', 'provider:oauth', ['read']]);
  assert.deepEqual((await c.resources.view(owner.actor, await c.resources.get(application.id))).data,
    { kind: 'application', values: [{ name: 'application', hidden: true, bytes: 13 }], application: { ...registered, fields: {} } });
  assert.deepEqual((await c.resources.view(owner.actor, await c.resources.get(plain.id))).data,
    { kind: 'values', values: [{ name: 'value', hidden: true, bytes: 11 }] });
  assert.deepEqual((await c.resources.list(owner.actor, owner.actor.id, { query: 'Account' })).items.map(item => item.id).sort(),
    [first.id, second.id].sort());
  assert.deepEqual((await c.resources.list(owner.actor, owner.actor.id, { query: 'Client' })).items.map(({ id, name }) => [id, name]).sort(),
    [[application.id, 'Client'], [plain.id, 'Client']].sort());
  // What is sealed is what was sealed, and what the item says of it matches, so its holder's device seals it again.
  const current = await c.custody.read(owner.actor, first.id);
  assert.deepEqual([current.content.values[0]!.sealed, current.content.metadata],
    [before.values[0]!.sealed, { kind: 'connection', values: tokens, connection: held }]);
  assert.equal(decode(await openValue(current.content, 'connection', owner.keys.privateKey, owner.keys.publicKey)), 'first-tokens');
  await c.custody.put(owner.actor, { id: first.id, name: 'Account', ownerId: owner.actor.id, version: current.version,
    content: await resealItem(current.content, owner.keys, await c.custody.recipients(await c.resources.get(first.id)), 2) });
  assert.deepEqual((await f.db.one<{ result: unknown }>('SELECT result FROM connection_operations WHERE id=$1', [renewal]))!.result, before);
  const past = await Promise.all([saved, connected].map(id => c.operations.get(owner.actor, id)));
  assert.deepEqual(past.map(operation => operation.result), [
    { ...shown, id: application.id, kind: 'item', name: 'Client',
      data: { kind: 'application', values: [{ name: 'application', hidden: true, bytes: 13 }], application: { ...registered, fields: {} } } },
    { ...shown, id: first.id, kind: 'item', name: 'Account', data: { kind: 'connection', values: tokens,
      connection: { ...held, account: 'person@example.test', methodName: 'Provider', fields: {}, settings: [], services: [] } } },
  ]);
  for (const { id, part } of transfers) {
    const row = await f.db.one<{ operation_record: string }>('SELECT operation_record FROM requests WHERE id=$1', [id]);
    const opened = await f.vault.decrypt<{ operation: { input: { content?: { metadata: { kind: string } } } } }>(row!.operation_record, 'request:' + id);
    assert.equal(opened.operation.input.content?.metadata.kind, part);
  }
});

test('移行のあと、サービスに届くアイテムは同じ名前を持て、値だけのアイテムの名前は持ち主ごとに1つに保ち、アプリと同じ名前のアイテムも保つ', async t => {
  const f = await fixture(); t.after(f.close);
  const owner = await f.person('Owner');
  await f.db.pool.query(`DELETE FROM schema_migrations WHERE name IN ('022-names','026-item-kinds');
    DROP INDEX resources_name;
    CREATE UNIQUE INDEX resources_name ON resources(owner_id,kind,name,(kind='item' AND data ? 'application'))
      WHERE NOT data ? 'connection'`);
  const plain = { values: [{ name: 'value', hidden: true, bytes: 0 }] };
  const application = { values: [{ name: 'application', hidden: true, bytes: 0 }],
    application: { methodId: 'provider:oauth', clientId: 'client-1', generation: randomUUID() } };
  await f.resources.insert(owner.actor.id, 'item', 'Client', plain);
  await f.resources.insert(owner.actor.id, 'item', 'Client', application);
  await f.db.migrate(f.config, f.bucket);
  await f.db.migrate(f.config, f.bucket);
  const entered = { kind: 'connection', values: [{ name: 'token', hidden: true, bytes: 0 }],
    connection: { kind: 'entered', methodId: 'openai:api_key' } };
  const plainNow = { kind: 'values', ...plain };
  const appNow = { kind: 'application', ...application };
  await f.resources.insert(owner.actor.id, 'item', 'OpenAI', entered);
  await f.resources.insert(owner.actor.id, 'item', 'OpenAI', entered);
  await f.resources.insert(owner.actor.id, 'item', 'OpenAI', plainNow);
  await assert.rejects(f.resources.insert(owner.actor.id, 'item', 'OpenAI', plainNow), { code: '23505' });
  await assert.rejects(f.resources.insert(owner.actor.id, 'item', 'Client', appNow), { code: '23505' });
});

test('入力した値を1つの文書として持つアイテムや、それを運ぶ確認待ちの依頼が残る間は移行を止め、なくなると進める', async t => {
  const f = await fixture(); t.after(f.close);
  const owner = await f.person('Owner'), receiver = await f.person('Receiver');
  const applied = async () => !!await f.db.one("SELECT 1 FROM schema_migrations WHERE name='023-entered-values'");
  const document = { values: [{ name: 'connection', hidden: true, bytes: 0 }], connection: { state: 'ready', methodId: 'openai:api_key',
    methodKind: 'token', generation: randomUUID(), appId: null, accountId: null, accountVerified: false, scopes: [], scopesStatus: 'unknown',
    outputs: ['OPENAI_API_KEY'] } };
  await f.db.pool.query("DELETE FROM schema_migrations WHERE name='023-entered-values'");
  const kept = await f.resources.insert(owner.actor.id, 'item', 'OpenAI', document);
  await assert.rejects(f.db.migrate(f.config, f.bucket), /1 items still keep/);
  assert.equal(await applied(), false);
  // A device of its holder keeps it as values. A transfer waiting for its answer still carries the document.
  await f.db.pool.query('UPDATE resources SET data=$2 WHERE id=$1', [kept.id,
    { values: [{ name: 'token', hidden: true, bytes: 0 }], method: 'openai:api_key' }]);
  const id = randomUUID(), operation = { name: 'resource.transfer', inputs: [], input: { id: kept.id, to: receiver.actor.id, version: 1,
    content: { revision: 2, updatedAt: new Date().toISOString(), metadata: document, values: [] } } };
  await f.db.pool.query(`INSERT INTO requests(id,from_id,to_id,owner_id,state,operation_record,expires_at)
    VALUES($1,$2,$3,$3,'pending',$4,now()+interval '1 day')`, [id, owner.actor.id, receiver.actor.id,
    await f.vault.encrypt({ creatorActor: owner.actor, operation, submission: null }, 'request:' + id)]);
  await assert.rejects(f.db.migrate(f.config, f.bucket), new RegExp('request ' + id));
  assert.equal(await applied(), false);
  await f.db.pool.query("UPDATE requests SET state='withdrawn' WHERE id=$1", [id]);
  await f.db.migrate(f.config, f.bucket);
  assert.equal(await applied(), true);
});

test('移行でサーバーが読める形で置いていたファイルを、開ける人だけが開ける値のアイテムにし、読める写しを消す', async t => {
  const f = await fixture(); t.after(f.close);
  const owner = await f.person('File owner'), friend = await f.person('Friend'), small = Buffer.from('kept content');
  const large = Buffer.alloc(1_500_000, 7);
  await f.keep(owner.actor, owner.actor.id, 'memo.md', 'an item that has the name already');
  // The database as it was: files kept readable in the bucket, under the keys their resources name.
  await f.db.pool.query(`DELETE FROM schema_migrations WHERE name IN ('024-values-kept-apart','025-content-segments','026-item-kinds','029-principal-roles');
    ALTER TABLE relations DROP CONSTRAINT relations_role_check;
    DROP TABLE value_content_segments; DROP TABLE value_contents; DROP FUNCTION release_content;
    ALTER TABLE resources ADD COLUMN private_data text;
    ALTER TABLE resources DROP CONSTRAINT resources_kind_check;
    ALTER TABLE resources ADD CONSTRAINT resources_kind_check CHECK (kind IN ('item','service','method','object'));
    CREATE TABLE object_blobs (id uuid PRIMARY KEY, resource_id uuid REFERENCES resources(id) ON DELETE SET NULL,
      created_at timestamptz NOT NULL DEFAULT now())`);
  const files = [];
  for (const [name, bytes] of [['memo.md', small], ['large.bin', large]] as const) {
    const id = randomUUID(), blob = randomUUID();
    await f.db.pool.query(`INSERT INTO resources(id,owner_id,kind,name,data,private_data) VALUES($1,$2,'object',$3,$4,$5)`,
      [id, owner.actor.id, name, { size: bytes.byteLength, contentType: 'application/octet-stream' }, blob]);
    await f.db.pool.query('INSERT INTO object_blobs(id,resource_id) VALUES($1,$2)', [blob, id]);
    await f.bucket.put('objects/' + blob, bytes);
    files.push({ id, bytes });
  }
  const leftover = randomUUID();
  await f.db.pool.query('INSERT INTO object_blobs(id) VALUES($1)', [leftover]);
  await f.bucket.put('objects/' + leftover, Buffer.from('left over'));
  await f.db.pool.query("INSERT INTO relations(subject_id,relation,resource_id) VALUES($1,'user',$2)", [friend.actor.id, files[0]!.id]);
  await f.db.pool.query("INSERT INTO operations(id,owner_id,actor_id,name,state,record) VALUES($1,$2,$2,'object.create','succeeded','')",
    [randomUUID(), owner.actor.id]);

  await f.db.migrate(f.config, f.bucket);
  await f.db.migrate(f.config, f.bucket);
  assert.deepEqual([...f.bucket.objects.keys()].filter(key => key.startsWith('objects/')), []);
  const memo = await f.resources.get(files[0]!.id);
  assert.equal(memo.kind, 'item');
  assert.equal(memo.name, 'memo.md (2)');
  assert.deepEqual(memo.data, { kind: 'values', values: [{ name: 'value', hidden: true, bytes: small.byteLength }] });
  const reader = { segment: async (id: string, index: number) => f.contents.segment(owner.actor, id, index) };
  for (const [index, file] of files.entries()) {
    const content = await f.custody.get(file.id);
    assert.deepEqual(Buffer.from(await openValue(content, 'value', owner.keys.privateKey, owner.keys.publicKey, reader)), file.bytes);
    assert.equal('content' in content.values[0]!.sealed, index === 1);
  }
  // Whoever used a file opens the item it became.
  assert.deepEqual(Buffer.from(await openValue(await f.custody.get(files[0]!.id), 'value', friend.keys.privateKey, friend.keys.publicKey)), small);
  assert.equal((await f.db.one("SELECT count(*)::int n FROM operations WHERE name LIKE 'object.%'"))!.n, 0);
  assert.equal(await f.db.one("SELECT to_regclass('object_blobs') AS t").then(row => row!.t), null);
  await assert.rejects(f.db.pool.query("INSERT INTO resources(id,owner_id,kind,name,data) VALUES($1,$2,'object','x','{}')",
    [randomUUID(), owner.actor.id]), { code: '23514' });
});

test('移行でアイテムを値・入力した接続・管理する接続・アプリに明示的に分け、記録と譲渡依頼と名前の一意性を保つ', async t => {
  const f = await fixture(); t.after(f.close);
  const owner = await f.person('Owner'), receiver = await f.person('Receiver');
  const heldLegacy = { state: 'ready', methodId: 'provider:oauth', methodKind: 'oauth', generation: randomUUID(), appId: null,
    accountId: 'account-1', accountVerified: true, scopes: ['read'], scopesStatus: 'reported', outputs: ['ACCESS_TOKEN'] };
  const registered = { methodId: 'provider:oauth', clientId: 'client-1', generation: randomUUID() };
  const plain = await f.keep(owner.actor, owner.actor.id, 'Plain', 'plain-secret');
  const managed = await f.keep(owner.actor, owner.actor.id, 'OAuth', 'oauth-tokens', 'connection', { kind: 'managed', ...heldLegacy });
  const app = await f.keep(owner.actor, owner.actor.id, 'Client', 'client-secret', 'application', registered);
  const enteredId = randomUUID(), enteredValues = [{ name: 'token', hidden: true, bytes: 12 },
    { name: 'projectId', hidden: false, text: 'proj_legacy' }];
  const enteredContent = await resealItem(
    { ...(await f.custody.read(owner.actor, plain.id)).content,
      values: [{ name: 'token', sealed: (await f.custody.read(owner.actor, plain.id)).content.values[0]!.sealed }],
      metadata: { kind: 'connection', values: enteredValues, connection: { kind: 'entered', methodId: 'openai:api_key' } } },
    owner.keys, await f.custody.ownerRecipients(owner.actor.id), 1);
  const beforeContext = await createContext(f.config, { db: f.db });
  const entered = await beforeContext.custody.put(owner.actor, { id: enteredId, name: 'OpenAI', ownerId: owner.actor.id, content: enteredContent });
  // Downgrade stored rows, custody metadata, connection_operations, a pending transfer, and historical operations to pre-026 shape.
  const managedBefore = (await f.custody.read(owner.actor, managed.id)).content;
  const legacyRenewal = { ...managedBefore, metadata: { values: managedBefore.metadata.values, connection: heldLegacy } };
  const renewalId = randomUUID();
  await f.db.pool.query(`INSERT INTO connection_operations(id,resource_id,renewer_id,expected_revision,state,result)
    VALUES($1,$2,$3,1,'committed',$4)`, [renewalId, managed.id, owner.actor.id, JSON.stringify(legacyRenewal)]);
  const transferId = randomUUID();
  const transferResealed = await resealItem((await f.custody.read(owner.actor, entered.id)).content, owner.keys,
    [{ publicKey: receiver.keys.publicKey }], 2);
  const transferLegacy = { id: entered.id, to: receiver.actor.id, version: entered.version,
    content: { ...transferResealed, metadata: { values: enteredValues, method: 'openai:api_key' } } };
  await f.db.pool.query(`INSERT INTO requests(id,from_id,to_id,owner_id,state,operation_record,expires_at)
    VALUES($1,$2,$3,$3,'pending',$4,now()+interval '1 day')`, [transferId, owner.actor.id, receiver.actor.id,
    await f.vault.encrypt({ creatorActor: owner.actor, submission: null,
      operation: { name: 'resource.transfer', input: transferLegacy, inputs: [] } }, 'request:' + transferId)]);
  const now = new Date().toISOString();
  const baseView = { ownerId: owner.actor.id, kind: 'item', version: 1, createdAt: now, updatedAt: now, permissions: ['read'] };
  const opIds = { plain: randomUUID(), entered: randomUUID(), managed: randomUUID(), app: randomUUID(),
    connectedEntered: randomUUID(), connectedManaged: randomUUID() };
  const opRows: Array<[string, string, unknown]> = [
    [opIds.plain, 'item.save', { ...baseView, id: plain.id, name: 'Plain', data: { values: [{ name: 'value', hidden: true, bytes: 12 }] } }],
    [opIds.entered, 'item.save', { ...baseView, id: entered.id, name: 'OpenAI', data: { values: enteredValues, method: 'openai:api_key',
      connection: { state: 'ready', methodId: 'openai:api_key', methodKind: 'token', methodName: 'API key', appId: null, accountId: null,
        accountVerified: false, scopes: [], scopesStatus: 'unknown', outputs: ['OPENAI_API_KEY'], account: '',
        fields: { projectId: 'proj_legacy' }, settings: [], services: [{ id: 'openai', name: 'OpenAI' }] } } }],
    [opIds.managed, 'item.save', { ...baseView, id: managed.id, name: 'OAuth', data: { values: [{ name: 'connection', hidden: true, bytes: 12 }],
      connection: { ...heldLegacy, account: 'person@example.test', methodName: 'Provider', fields: {}, settings: [], services: [] } } }],
    [opIds.app, 'app.save', { ...baseView, id: app.id, name: 'Client', data: { values: [{ name: 'application', hidden: true, bytes: 13 }],
      application: { ...registered, fields: {} } } }],
    [opIds.connectedEntered, 'connection.connect', { kind: 'connected', id: entered.id, metadata: { methodId: 'openai:api_key', methodKind: 'token' } }],
    [opIds.connectedManaged, 'connection.connect', { kind: 'connected', id: managed.id, metadata: heldLegacy }],
  ];
  for (const [id, name, result] of opRows)
    await f.db.pool.query(`INSERT INTO operations(id,owner_id,actor_id,name,state,record) VALUES($1,$2,$2,$3,'succeeded',$4)`,
      [id, owner.actor.id, name, await f.vault.encrypt({ actor: owner.actor, input: { ownerId: owner.actor.id }, result,
        proof: null, continuation: null, inFlight: false, submission: null }, 'operation:' + id)]);
  await f.db.pool.query("DELETE FROM schema_migrations WHERE name='026-item-kinds'; DROP INDEX resources_name");
  await f.db.pool.query("UPDATE resources SET data=jsonb_build_object('values',data->'values') WHERE id=$1", [plain.id]);
  await f.db.pool.query("UPDATE resources SET data=jsonb_build_object('values',data->'values','method','openai:api_key') WHERE id=$1", [entered.id]);
  await f.db.pool.query("UPDATE resources SET data=jsonb_build_object('values',data->'values','connection',((data->'connection')-'kind') || jsonb_build_object('account','person@example.test')) WHERE id=$1", [managed.id]);
  await f.db.pool.query("UPDATE resources SET data=jsonb_build_object('values',data->'values','application',data->'application') WHERE id=$1", [app.id]);
  await f.db.pool.query("UPDATE resource_custody SET content=jsonb_set(content,'{metadata}',jsonb_build_object('values',content->'metadata'->'values')) WHERE resource_id=$1", [plain.id]);
  await f.db.pool.query("UPDATE resource_custody SET content=jsonb_set(content,'{metadata}',jsonb_build_object('values',content->'metadata'->'values','method','openai:api_key')) WHERE resource_id=$1", [entered.id]);
  await f.db.pool.query("UPDATE resource_custody SET content=jsonb_set(content,'{metadata}',jsonb_build_object('values',content->'metadata'->'values','connection',(content->'metadata'->'connection')-'kind')) WHERE resource_id=$1", [managed.id]);
  await f.db.pool.query("UPDATE resource_custody SET content=jsonb_set(content,'{metadata}',jsonb_build_object('values',content->'metadata'->'values','application',content->'metadata'->'application')) WHERE resource_id=$1", [app.id]);
  await f.db.pool.query(`CREATE UNIQUE INDEX resources_name ON resources(owner_id,kind,name,(kind='item' AND data ? 'application'))
    WHERE NOT (data ? 'connection' OR data ? 'method')`);

  await f.db.migrate(f.config, f.bucket);
  await f.db.migrate(f.config, f.bucket);
  const c = await createContext(f.config, { db: f.db });

  const plainView = await c.resources.view(owner.actor, await c.resources.get(plain.id));
  assert.deepEqual(plainView.data, { kind: 'values', values: [{ name: 'value', hidden: true, bytes: 12 }] });
  const enteredView = await c.resources.view(owner.actor, await c.resources.get(entered.id));
  assert.equal(enteredView.kind, 'item');
  if (enteredView.kind !== 'item' || enteredView.data.kind !== 'connection') throw new Error('Expected entered connection.');
  assert.equal(enteredView.data.connection.kind, 'entered');
  assert.equal(enteredView.data.connection.methodId, 'openai:api_key');
  assert.deepEqual(enteredView.data.connection.fields, { projectId: 'proj_legacy' });
  const managedView = await c.resources.view(owner.actor, await c.resources.get(managed.id));
  assert.equal(managedView.kind, 'item');
  if (managedView.kind !== 'item' || managedView.data.kind !== 'connection' || managedView.data.connection.kind !== 'managed')
    throw new Error('Expected managed connection.');
  assert.equal(managedView.data.connection.account, 'person@example.test');
  assert.equal(managedView.data.connection.state, 'ready');
  const managedCustody = await c.custody.read(owner.actor, managed.id);
  assert.deepEqual(managedCustody.content.metadata, { kind: 'connection', values: [{ name: 'connection', hidden: true, bytes: 12 }],
    connection: { kind: 'managed', ...heldLegacy } });
  const appView = await c.resources.view(owner.actor, await c.resources.get(app.id));
  assert.equal(appView.kind, 'item');
  if (appView.kind !== 'item' || appView.data.kind !== 'application') throw new Error('Expected application.');
  assert.equal(appView.data.application.clientId, 'client-1');
  const renewal = await f.db.one<{ result: typeof managedBefore }>('SELECT result FROM connection_operations WHERE id=$1', [renewalId]);
  assert.deepEqual(renewal!.result, managedBefore);

  // Historical operation results are upgraded to the discriminated shape without synthetic fields on entered connections.
  const plainOp = (await c.operations.get(owner.actor, opIds.plain)).result as { data: Record<string, unknown> };
  assert.deepEqual(plainOp.data, { kind: 'values', values: [{ name: 'value', hidden: true, bytes: 12 }] });
  const enteredOp = (await c.operations.get(owner.actor, opIds.entered)).result as { data: Record<string, unknown> };
  assert.equal(enteredOp.data.kind, 'connection');
  assert.deepEqual(enteredOp.data.connection, { kind: 'entered', methodId: 'openai:api_key', methodKind: 'token', methodName: 'API key',
    services: [{ id: 'openai', name: 'OpenAI' }], account: '', outputs: ['OPENAI_API_KEY'], fields: { projectId: 'proj_legacy' }, settings: [] });
  const managedOp = (await c.operations.get(owner.actor, opIds.managed)).result as { data: Record<string, unknown> };
  assert.equal(managedOp.data.kind, 'connection');
  assert.equal((managedOp.data.connection as Record<string, unknown>).kind, 'managed');
  const appOp = (await c.operations.get(owner.actor, opIds.app)).result as { data: Record<string, unknown> };
  assert.equal(appOp.data.kind, 'application');
  assert.deepEqual((await c.operations.get(owner.actor, opIds.connectedEntered)).result,
    { kind: 'connected', id: entered.id, metadata: { kind: 'entered', methodId: 'openai:api_key', methodKind: 'token' } });
  assert.deepEqual((await c.operations.get(owner.actor, opIds.connectedManaged)).result,
    { kind: 'connected', id: managed.id, metadata: { kind: 'managed', ...heldLegacy } });

  // Pending transfer request carrying an entered connection is upgraded to discriminated metadata shape.
  const upgradedReq = await f.db.one<{ operation_record: string }>('SELECT operation_record FROM requests WHERE id=$1', [transferId]);
  const openedReq = await f.vault.decrypt<{ operation: { input: { content?: { metadata: { kind: string; connection?: { kind: string } } } } } }>(
    upgradedReq!.operation_record, 'request:' + transferId);
  assert.equal(openedReq.operation.input.content?.metadata.kind, 'connection');
  assert.equal(openedReq.operation.input.content?.metadata.connection?.kind, 'entered');

  // Uniqueness: duplicate connection names are allowed; plain values and applications remain unique in their own namespaces.
  await f.resources.insert(owner.actor.id, 'item', 'OAuth', { kind: 'connection', values: [{ name: 'token', hidden: true, bytes: 0 }],
    connection: { kind: 'entered', methodId: 'openai:api_key' } });
  await f.resources.insert(owner.actor.id, 'item', 'Client', { kind: 'values', values: [{ name: 'value', hidden: true, bytes: 0 }] });
  await assert.rejects(f.resources.insert(owner.actor.id, 'item', 'Plain', { kind: 'values',
    values: [{ name: 'value', hidden: true, bytes: 0 }] }), { code: '23505' });
  await assert.rejects(f.resources.insert(owner.actor.id, 'item', 'Client', { kind: 'application',
    values: [{ name: 'application', hidden: true, bytes: 0 }], application: registered }), { code: '23505' });
});

test('移行でアカウント統合用の列と未完了の統合チャレンジを削除し、統合済みプリンシパルが残っていれば止める', async t => {
  const f = await fixture(); t.after(f.close);
  const target = await f.person('Target'), source = await f.person('Source');
  const applied = async () => !!await f.db.one("SELECT 1 FROM schema_migrations WHERE name='027-no-account-merge'");
  await f.db.pool.query(`DELETE FROM schema_migrations WHERE name='027-no-account-merge';
    ALTER TABLE principals ADD COLUMN retired_at timestamptz,
      ADD COLUMN merged_into uuid REFERENCES principals(id) ON DELETE SET NULL CHECK (merged_into <> id)`);
  const mergeChallenge = randomUUID(), emailMergeChallenge = randomUUID(), normalEmailChallenge = randomUUID();
  await f.db.pool.query(
    `INSERT INTO challenges(id,kind,principal_id,data,expires_at) VALUES
      ($1,'merge',$4,$5,now()+interval '10 minutes'),
      ($2,'email',NULL,$6,now()+interval '10 minutes'),
      ($3,'email',NULL,$7,now()+interval '10 minutes')`,
    [
      mergeChallenge,
      emailMergeChallenge,
      normalEmailChallenge,
      target.actor.id,
      JSON.stringify({ from: source.actor.id, credentialId: randomUUID() }),
      JSON.stringify({ email: 'source@example.test', tokenHash: 'h1', returnTo: '/account', mergeTo: target.actor.id }),
      JSON.stringify({ email: 'keep@example.test', tokenHash: 'h2', returnTo: '/' }),
    ],
  );
  await f.db.pool.query('UPDATE principals SET retired_at=now(),merged_into=$2 WHERE id=$1', [source.actor.id, target.actor.id]);
  await assert.rejects(f.db.migrate(f.config, f.bucket), /retired or merged principals/);
  assert.equal(await applied(), false);

  await f.db.pool.query('UPDATE principals SET retired_at=NULL,merged_into=NULL WHERE id=$1', [source.actor.id]);
  await f.db.migrate(f.config, f.bucket);
  await f.db.migrate(f.config, f.bucket);
  assert.equal(await applied(), true);
  const columns = await f.db.all<{ column_name: string }>(
    `SELECT column_name FROM information_schema.columns
      WHERE table_schema=current_schema() AND table_name='principals' AND column_name IN ('retired_at','merged_into')`,
  );
  assert.deepEqual(columns, []);
  const remaining = await f.db.all<{ id: string }>('SELECT id FROM challenges ORDER BY id');
  assert.deepEqual(remaining.map(row => row.id), [normalEmailChallenge]);
});

test('移行でカスタムサービス・接続方法が残っていれば止め、なければkindをitemのみに制限する', async t => {
  const f = await fixture(); t.after(f.close);
  const owner = await f.person('Owner');
  const applied = async () => !!await f.db.one("SELECT 1 FROM schema_migrations WHERE name='028-no-custom-services-methods'");
  await f.db.pool.query(`DELETE FROM schema_migrations WHERE name='028-no-custom-services-methods';
    ALTER TABLE resources DROP CONSTRAINT resources_kind_check;
    ALTER TABLE resources ADD CONSTRAINT resources_kind_check CHECK (kind IN ('item','service','method'))`);

  // Rejects when a custom service or method row exists.
  const customService = randomUUID();
  await f.db.pool.query(
    `INSERT INTO resources(id,owner_id,kind,name,data) VALUES($1,$2,'service','Custom','{"name":"Custom","methods":{}}')`,
    [customService, owner.actor.id],
  );
  await assert.rejects(f.db.migrate(f.config, f.bucket), /custom service or method/);
  assert.equal(await applied(), false);
  await f.db.pool.query('DELETE FROM resources WHERE id=$1', [customService]);

  // Rejects when an item references a custom method UUID in connection.methodId or application.methodId.
  const customMethodId = randomUUID();
  const connItem = randomUUID();
  await f.db.pool.query(
    `INSERT INTO resources(id,owner_id,kind,name,data) VALUES($1,$2,'item','Legacy conn',$3)`,
    [connItem, owner.actor.id, JSON.stringify({ kind: 'connection', values: [], connection: { kind: 'entered', methodId: customMethodId } })],
  );
  await assert.rejects(f.db.migrate(f.config, f.bucket), /custom method UUID/);
  assert.equal(await applied(), false);
  await f.db.pool.query('DELETE FROM resources WHERE id=$1', [connItem]);

  const appItem = randomUUID();
  await f.db.pool.query(
    `INSERT INTO resources(id,owner_id,kind,name,data) VALUES($1,$2,'item','Legacy app',$3)`,
    [appItem, owner.actor.id, JSON.stringify({ kind: 'application', values: [], application: { methodId: customMethodId, clientId: 'c', generation: randomUUID() } })],
  );
  await assert.rejects(f.db.migrate(f.config, f.bucket), /custom method UUID/);
  assert.equal(await applied(), false);
  await f.db.pool.query('DELETE FROM resources WHERE id=$1', [appItem]);

  // Succeeds idempotently when clean and enforces kind = 'item'.
  await f.db.migrate(f.config, f.bucket);
  await f.db.migrate(f.config, f.bucket);
  assert.equal(await applied(), true);
  for (const kind of ['service', 'method']) {
    await assert.rejects(
      f.db.pool.query(`INSERT INTO resources(id,owner_id,kind,name,data) VALUES($1,$2,$3,'x','{}')`, [randomUUID(), owner.actor.id, kind]),
      { code: '23514' },
    );
  }
});

test('029 は対象に合わない関係があると移行を止め、移行後も対象ごとに関係を制限する', async t => {
  const f = await fixture();
  t.after(f.close);
  const owner = await f.person(), subject = await f.person('Subject');
  const file = await f.keep(owner.actor, owner.actor.id, 'Note', 'value');
  const applied = async () => !!await f.db.one("SELECT 1 FROM schema_migrations WHERE name='029-principal-roles'");
  const insert = (role: string, principal: string | null, resource: string | null) =>
    f.db.pool.query('INSERT INTO relations(subject_id,relation,principal_id,resource_id) VALUES($1,$2,$3,$4)',
      [subject.actor.id, role, principal, resource]);
  const invalid = { code: '23514', constraint: 'relations_role_check' };
  await assert.rejects(insert('reader', owner.actor.id, null), invalid);
  await assert.rejects(insert('member', null, file.id), invalid);
  await f.db.pool.query(`DELETE FROM schema_migrations WHERE name='029-principal-roles';
    ALTER TABLE relations DROP CONSTRAINT relations_role_check`);
  await insert('member', owner.actor.id, null);
  await insert('reader', null, file.id);
  await insert('reader', owner.actor.id, null);
  await assert.rejects(f.db.migrate(f.config, f.bucket), /roles invalid for their targets/);
  assert.equal(await applied(), false);
  assert.equal((await f.db.pool.query("DELETE FROM relations WHERE principal_id IS NOT NULL AND relation='reader'")).rowCount, 1);
  await insert('member', null, file.id);
  await assert.rejects(f.db.migrate(f.config, f.bucket), /roles invalid for their targets/);
  assert.equal(await applied(), false);
  assert.equal((await f.db.pool.query("DELETE FROM relations WHERE resource_id IS NOT NULL AND relation='member'")).rowCount, 1);
  await f.db.migrate(f.config, f.bucket);
  await f.db.migrate(f.config, f.bucket);
  assert.equal(await applied(), true);
  assert.equal((await f.db.pool.query('SELECT * FROM relations')).rowCount, 2);
  await assert.rejects(insert('reader', owner.actor.id, null), invalid);
  await assert.rejects(insert('member', null, file.id), invalid);
});

test('030 は transfers テーブルを作り、requests.proposal を消し、旧移管依頼と履歴から暗号文と agreedBy を除去する', async t => {
  const f = await fixture();
  t.after(f.close);
  const owner = await f.person('Owner'), receiver = await f.person('Receiver');
  const file = await f.keep(owner.actor, owner.actor.id, 'Note', 'secret');
  const applied = async () => !!await f.db.one("SELECT 1 FROM schema_migrations WHERE name='030-transfers'");
  await f.db.pool.query(`DELETE FROM schema_migrations WHERE name='030-transfers';
    DROP TABLE IF EXISTS transfers;
    ALTER TABLE requests ADD COLUMN IF NOT EXISTS proposal jsonb`);

  const reqId = randomUUID(), opId = randomUUID();
  const reqRecord = await f.vault.encrypt({
    creatorActor: { ...owner.actor, agreedBy: receiver.actor.id },
    operation: { name: 'resource.transfer', input: { id: file.id, to: receiver.actor.id, version: 1, content: { secret: 'cipher' } }, inputs: [] },
    submission: null,
  }, 'request:' + reqId);
  await f.db.pool.query(
    `INSERT INTO requests(id,from_id,to_id,owner_id,state,operation_record,proposal,expires_at)
     VALUES($1,$2,$3,$3,'pending',$4,$5,now()+interval '1 day')`,
    [reqId, owner.actor.id, receiver.actor.id, reqRecord, { kind: 'transfer', itemId: file.id, to: receiver.actor.id }],
  );
  const opRecord = await f.vault.encrypt({
    actor: { ...owner.actor, agreedBy: receiver.actor.id },
    input: { id: file.id, to: receiver.actor.id, version: 1, content: { secret: 'cipher' } },
    result: { ok: true }, proof: null, continuation: null, inFlight: false, submission: null,
  }, 'operation:' + opId);
  await f.db.pool.query(
    `INSERT INTO operations(id,request_id,owner_id,actor_id,name,state,record)
     VALUES($1,$2,$3,$3,'resource.transfer','succeeded',$4)`,
    [opId, reqId, owner.actor.id, opRecord],
  );

  await f.db.migrate(f.config, f.bucket);
  await f.db.migrate(f.config, f.bucket);
  assert.equal(await applied(), true);

  // requests.proposal column is gone.
  const propCol = await f.db.one("SELECT 1 FROM information_schema.columns WHERE table_name='requests' AND column_name='proposal'");
  assert.equal(propCol, undefined);

  // Pending transfer request is expired and scrubbed.
  const reqRow = await f.db.one<{ state: string; operation_record: string }>('SELECT state, operation_record FROM requests WHERE id=$1', [reqId]);
  assert.equal(reqRow?.state, 'expired');
  const reqDecrypted = await f.vault.decrypt<{ creatorActor: Record<string, unknown>; operation: { input: Record<string, unknown> } }>(
    reqRow!.operation_record, 'request:' + reqId);
  assert.equal('agreedBy' in reqDecrypted.creatorActor, false);
  assert.equal('content' in reqDecrypted.operation.input, false);

  // Historical transfer operation is scrubbed and still readable via Operations.get().
  const opRow = await f.db.one<{ record: string }>('SELECT record FROM operations WHERE id=$1', [opId]);
  const opDecrypted = await f.vault.decrypt<{ actor: Record<string, unknown>; input: Record<string, unknown> }>(
    opRow!.record, 'operation:' + opId);
  assert.equal('agreedBy' in opDecrypted.actor, false);
  assert.equal('content' in opDecrypted.input, false);

  const c = await createContext(f.config, { db: f.db });
  const viewed = await c.operations.get(owner.actor, opId);
  assert.equal(viewed.name, 'resource.transfer');
  assert.equal(viewed.state, 'succeeded');
});

test('既存のOAuth中継テーブルにブラウザの照合用の列を追加する', async t => {
  const f = await fixture(); t.after(f.close);
  await f.db.pool.query(`DELETE FROM schema_migrations WHERE name='031-oauth-relay-browser';
    ALTER TABLE oauth_relays DROP COLUMN browser_digest`);
  await f.db.migrate(f.config, f.bucket);
  const column = await f.db.one(`SELECT data_type, is_nullable FROM information_schema.columns
    WHERE table_schema=current_schema() AND table_name='oauth_relays' AND column_name='browser_digest'`);
  assert.deepEqual(column, { data_type: 'text', is_nullable: 'YES' });
});
