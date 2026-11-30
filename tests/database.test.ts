import test from 'node:test';
import { randomUUID } from 'node:crypto';
import assert from 'node:assert/strict';
import { enroll, fixture, openItemValue } from './support.js';
import { createContext } from '../server/context.js';
import { Accounts } from '../server/accounts.js';
import { hash } from '../shared/digest.js';
import { openValue, resealItem } from '../shared/custody.js';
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
  const held = { state: 'ready', methodId: 'provider:oauth', methodKind: 'oauth', generation: randomUUID(), appId: null,
    accountId: 'account-1', accountVerified: true, scopes: ['read'], scopesStatus: 'reported', outputs: ['ACCESS_TOKEN'] };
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
    const input = { id: item.id, to, version: current.version, content: { revision: resealed.revision, updatedAt: resealed.updatedAt,
      metadata: resealed.metadata[part]!, sealed: resealed.values[0]!.sealed } };
    const proposal = { kind: 'transfer', itemId: item.id, to };
    const operation = { name: 'resource.transfer', input, inputs: [] };
    const record = await f.vault.encrypt({ creatorActor: owner.actor, operation, submission: null }, 'request:' + id);
    await f.db.pool.query(`INSERT INTO requests(id,from_id,to_id,owner_id,state,operation_record,proposal,expires_at,answered_at,answered_by)
      VALUES($1,$2,$3,$3,$4,$5,$6,now()+interval '1 day',CASE WHEN $4='approved' THEN now() END,
        CASE WHEN $4='approved' THEN $3::uuid END)`, [id, owner.actor.id, to, state, record, proposal]);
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
  await f.db.pool.query(`DELETE FROM schema_migrations WHERE name='021-one-kind';
    ALTER TABLE resources DROP CONSTRAINT resources_kind_check;
    DROP INDEX resources_name;
    UPDATE connection_operations SET result=jsonb_build_object('revision',result->'revision','updatedAt',result->'updatedAt',
      'metadata',result->'metadata'->'connection','sealed',result->'values'->0->'sealed');
    UPDATE resource_custody c SET content=jsonb_build_object('revision',c.content->'revision','updatedAt',c.content->'updatedAt',
      'metadata',c.content->'metadata'->(c.content->'values'->0->>'name'),'sealed',c.content->'values'->0->'sealed')
      FROM resources r WHERE r.id=c.resource_id AND (r.data ? 'connection' OR r.data ? 'application');
    UPDATE resources SET kind=CASE WHEN data ? 'connection' THEN 'connection' ELSE 'app' END,
      data=coalesce(data->'connection',data->'application') WHERE data ? 'connection' OR data ? 'application';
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
      data: { ...held, account: 'person@example.test', methodName: 'Provider', fields: {}, settings: [], services: [] } }],
  ] as const)
    await f.db.pool.query(`INSERT INTO operations(id,owner_id,actor_id,name,state,record) VALUES($1,$2,$2,$3,'succeeded',$4)`,
      [id, owner.actor.id, name, await f.vault.encrypt(record(result), 'operation:' + id)]);
  await f.db.migrate(f.config);
  await f.db.migrate(f.config);
  const c = await createContext(f.config, { db: f.db });
  const tokens = [{ name: 'connection', hidden: true, bytes: 12 }];
  const view = await c.resources.view(owner.actor, await c.resources.get(first.id));
  assert.equal(view.kind, 'item');
  if (view.kind !== 'item') return;
  assert.deepEqual([view.data.values, view.data.connection?.account, view.data.connection?.methodId, view.data.connection?.scopes],
    [tokens, 'person@example.test', 'provider:oauth', ['read']]);
  assert.deepEqual((await c.resources.view(owner.actor, await c.resources.get(application.id))).data,
    { values: [{ name: 'application', hidden: true, bytes: 13 }], application: { ...registered, fields: {} } });
  assert.deepEqual((await c.resources.view(owner.actor, await c.resources.get(plain.id))).data, { values: [{ name: 'value', hidden: true, bytes: 11 }] });
  assert.deepEqual((await c.resources.list(owner.actor, owner.actor.id, { query: 'Account' })).items.map(item => item.id).sort(),
    [first.id, second.id].sort());
  assert.deepEqual((await c.resources.list(owner.actor, owner.actor.id, { query: 'Client' })).items.map(({ id, name }) => [id, name]).sort(),
    [[application.id, 'Client'], [plain.id, 'Client']].sort());
  // What is sealed is what was sealed, and what the item says of it matches, so its holder's device seals it again.
  const current = await c.custody.read(owner.actor, first.id);
  assert.deepEqual([current.content.values[0]!.sealed, current.content.metadata], [before.values[0]!.sealed, { values: tokens, connection: held }]);
  assert.equal(decode(await openValue(current.content, 'connection', owner.keys.privateKey, owner.keys.publicKey)), 'first-tokens');
  await c.custody.put(owner.actor, { id: first.id, name: 'Account', ownerId: owner.actor.id, version: current.version,
    content: await resealItem(current.content, owner.keys, await c.custody.recipients(await c.resources.get(first.id)), 2) });
  assert.deepEqual((await f.db.one<{ result: unknown }>('SELECT result FROM connection_operations WHERE id=$1', [renewal]))!.result, before);
  const past = await Promise.all([saved, connected].map(id => c.operations.get(owner.actor, id)));
  assert.deepEqual(past.map(operation => operation.result), [
    { ...shown, id: application.id, kind: 'item', name: 'Client',
      data: { values: [{ name: 'application', hidden: true, bytes: 13 }], application: { ...registered, fields: {} } } },
    { ...shown, id: first.id, kind: 'item', name: 'Account', data: { values: tokens,
      connection: { ...held, account: 'person@example.test', methodName: 'Provider', fields: {}, settings: [], services: [] } } },
  ]);
  await c.operations.runApprovedPending();
  for (const { id, itemId, part, state } of transfers) {
    const request = state === 'pending' ? await c.requests.approve(receiver.actor, id) : await c.requests.get(receiver.actor, id);
    assert.equal(request.state, 'approved');
    assert.equal(request.performed?.state, 'succeeded');
    assert.equal((await c.resources.get(itemId)).owner_id, to);
    const { content } = await c.custody.read(receiver.actor, itemId);
    assert.equal(decode(await openValue(content, part, receiver.keys.privateKey, receiver.keys.publicKey)),
      part === 'connection' ? 'second-tokens' : 'client-secret');
  }
});

test('移行のあと、サービスに届くアイテムは同じ名前を持て、値だけのアイテムの名前は持ち主ごとに1つに保ち、アプリと同じ名前のアイテムも保つ', async t => {
  const f = await fixture(); t.after(f.close);
  const owner = await f.person('Owner');
  await f.db.pool.query(`DELETE FROM schema_migrations WHERE name='022-names';
    DROP INDEX resources_name;
    CREATE UNIQUE INDEX resources_name ON resources(owner_id,kind,name,(kind='item' AND data ? 'application'))
      WHERE NOT data ? 'connection'`);
  const plain = { values: [{ name: 'value', hidden: true, bytes: 0 }] };
  const application = { values: [{ name: 'application', hidden: true, bytes: 0 }],
    application: { methodId: 'provider:oauth', clientId: 'client-1', generation: randomUUID() } };
  await f.resources.insert(owner.actor.id, 'item', 'Client', plain);
  await f.resources.insert(owner.actor.id, 'item', 'Client', application);
  await f.db.migrate(f.config);
  await f.db.migrate(f.config);
  const entered = { values: [{ name: 'token', hidden: true, bytes: 0 }], method: 'openai:api_key' };
  await f.resources.insert(owner.actor.id, 'item', 'OpenAI', entered);
  await f.resources.insert(owner.actor.id, 'item', 'OpenAI', entered);
  await f.resources.insert(owner.actor.id, 'item', 'OpenAI', plain);
  await assert.rejects(f.resources.insert(owner.actor.id, 'item', 'OpenAI', plain), { code: '23505' });
  await assert.rejects(f.resources.insert(owner.actor.id, 'item', 'Client', application), { code: '23505' });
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
  await assert.rejects(f.db.migrate(f.config), /1 items still keep/);
  assert.equal(await applied(), false);
  // A device of its holder keeps it as values. A transfer waiting for its answer still carries the document.
  await f.db.pool.query('UPDATE resources SET data=$2 WHERE id=$1', [kept.id,
    { values: [{ name: 'token', hidden: true, bytes: 0 }], method: 'openai:api_key' }]);
  const id = randomUUID(), operation = { name: 'resource.transfer', inputs: [], input: { id: kept.id, to: receiver.actor.id, version: 1,
    content: { revision: 2, updatedAt: new Date().toISOString(), metadata: document, values: [] } } };
  await f.db.pool.query(`INSERT INTO requests(id,from_id,to_id,owner_id,state,operation_record,proposal,expires_at)
    VALUES($1,$2,$3,$3,'pending',$4,$5,now()+interval '1 day')`, [id, owner.actor.id, receiver.actor.id,
    await f.vault.encrypt({ creatorActor: owner.actor, operation, submission: null }, 'request:' + id),
    { kind: 'transfer', itemId: kept.id, to: receiver.actor.id }]);
  await assert.rejects(f.db.migrate(f.config), new RegExp('request ' + id));
  assert.equal(await applied(), false);
  await f.db.pool.query("UPDATE requests SET state='withdrawn' WHERE id=$1", [id]);
  await f.db.migrate(f.config);
  assert.equal(await applied(), true);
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
