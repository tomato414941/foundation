import { hash } from '../shared/digest.js';
import { flowFixture } from './flow-support.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { fixture, sealItemValue } from './support.js';
import { createContext } from '../server/context.js';
import { buildApp } from '../server/app.js';
import { newEncryptionKey, newIdentityKeys, encode, decode, open, publicPart, seal, thumbprint, unwrap, wrap } from '../shared/encryption.js';

test('OAuthの認可応答を開始したプリンシパルへ暗号化して中継し、同じ応答を受け付ける', async t => {
  const f = await flowFixture(); t.after(f.close);
  const app = await f.saveApp('google:oauth'), started = await f.authorize({ methodId: 'google:oauth', appId: app.id });
  const state = new URL(started.url).searchParams.get('state')!;
  const parameters = new URLSearchParams({ state, code: 'authorization-code', iss: 'https://accounts.google.com' });
  const callback = await f.app.inject({ cookies: { foundation_session: f.owner.token }, url: '/oauth/callback?' + parameters });
  assert.equal(callback.statusCode, 302);
  assert.equal(callback.headers.location,
    '/connections/complete?' + new URLSearchParams({ flow: started.flow.id, operation: started.flow.operationId }));
  const relayed = await f.app.inject({ url: '/api/oauth/relays/' + started.flow.id, headers: { authorization: 'Bearer ' + f.owner.token } });
  const result = relayed.json();
  assert.equal(decode(await open(result.sealed, f.owner.keys.privateKey, await thumbprint(f.owner.keys.publicKey), result.context)),
    parameters.toString());
  assert.equal((await f.app.inject({ cookies: { foundation_session: f.owner.token }, url: '/oauth/callback?' + parameters })).headers.location, callback.headers.location);
  parameters.set('code', 'another-code');
  assert.equal((await f.app.inject({ cookies: { foundation_session: f.owner.token }, url: '/oauth/callback?' + parameters })).headers.location, '/connections/complete?error=connection_expired');
  assert.equal((await f.app.inject({ url: '/api/oauth/relays/' + started.flow.id, headers: { authorization: 'Bearer ' + f.stranger.token } })).statusCode, 403);
});

test('HTTP APIで登録し、アイテムを保存して同じ権限で一覧を取得する', async (t) => {
  const f = await fixture(),
    context = await createContext(f.config, { db: f.db, mailer: f.mailer }),
    app = await buildApp(context);
  t.after(async () => {
    await app.close();
    await f.close();
  });
  const keys = await newIdentityKeys();
  const enrolled = await app.inject({ method: 'POST', url: '/api/auth/enroll',
    payload: { name: 'API caller', publicKey: publicPart(keys.encryption) } });
  assert.equal(enrolled.statusCode, 201, enrolled.body);
  const identity = enrolled.json(), headers = { authorization: 'Bearer ' + identity.token }, id = randomUUID();
  const recipients = await app.inject({ url: '/api/principals/' + identity.principal.id + '/recipients', headers });
  assert.deepEqual(recipients.json().items.map((recipient: { id: string }) => recipient.id), [identity.principal.id]);
  const content = await sealItemValue('api-value', recipients.json().items, 1);
  const created = await app.inject({ method: 'PUT', url: '/api/resources/' + id + '/custody',
    headers, payload: { id, name: 'API item', ownerId: identity.principal.id, content } });
  assert.equal(created.statusCode, 200, created.body);
  assert.equal(created.json().kind, 'item');
  const list = await app.inject({ url: '/api/principals/' + identity.principal.id + '/resources?kind=item', headers });
  assert.equal(list.statusCode, 200, list.body);
  assert.equal(list.json().items[0].id, id);
  const read = await app.inject({ url: '/api/resources/' + id + '/custody', headers });
  assert.equal(read.statusCode, 200, read.body);
  assert.deepEqual(read.json().content.values, 'values' in content ? content.values : null);
  const changed = await app.inject({
    method: 'PATCH',
    url: '/api/resources/' + id,
    headers,
    payload: { version: 7, name: 'Concurrent edit' },
  });
  assert.equal(changed.statusCode, 409);
});

test('JWEで保護した暗号鍵を保存し、不正な更新があっても復号できる鍵を保持する', async (t) => {
  const f = await fixture(),
    context = await createContext(f.config, { db: f.db, mailer: f.mailer }),
    app = await buildApp(context);
  t.after(async () => {
    await app.close();
    await f.close();
  });
  const owner = await f.person(), credentialId = randomUUID();
  await f.db.pool.query(
    "INSERT INTO credentials(id,principal_id,kind,name,identifier) VALUES($1,$2,'passkey','Passkey',$3)",
    [credentialId, owner.actor.id, randomUUID()],
  );
  const prf = crypto.getRandomValues(new Uint8Array(32));
  const wrappedKey = await wrap(owner.keys.privateKey, prf, owner.actor.id);
  const request = {
    method: 'PUT' as const,
    url: `/api/principals/${owner.actor.id}/credentials/${credentialId}/wrap`,
    headers: { authorization: 'Bearer ' + owner.token },
  };
  assert.equal((await app.inject({ ...request, payload: { wrappedKey, publicKey: owner.keys.publicKey } })).statusCode, 200);
  const parts = wrappedKey.split('.');
  parts[0] = Buffer.from(JSON.stringify({ alg: 'dir', enc: 'A128GCM', sub: owner.actor.id })).toString('base64url');
  const malformed = await app.inject({ ...request, payload: { wrappedKey: parts.join('.'), publicKey: owner.keys.publicKey } });
  assert.equal(malformed.statusCode, 400);
  const stale = await newEncryptionKey();
  const changed = await app.inject({ ...request, payload: {
    wrappedKey: await wrap(stale.privateKey, prf, owner.actor.id), publicKey: stale.publicKey,
  } });
  assert.equal(changed.statusCode, 409);
  assert.equal(changed.json().error.code, 'encryption_key_changed');
  const stored = await f.db.one<{ private_wrap: string }>('SELECT private_wrap FROM credentials WHERE id=$1', [credentialId]);
  assert.deepEqual(await unwrap(stored!.private_wrap, prf, owner.actor.id), owner.keys.privateKey);
});

test('プリンシパルを指定したパスキー認証では秘密鍵を取り出せるパスキーだけを候補にし、候補がなければ理由を返す', async (t) => {
  const f = await fixture(),
    context = await createContext(f.config, { db: f.db, mailer: f.mailer }),
    app = await buildApp(context);
  t.after(async () => {
    await app.close();
    await f.close();
  });
  const owner = await f.person(), holding = randomUUID(), other = randomUUID();
  const options = (payload: Record<string, string>) => app.inject({ method: 'POST', url: '/api/auth/passkeys/options',
    payload: { intent: 'authenticate', principalId: owner.actor.id, ...payload } });
  const offered = async (payload: Record<string, string> = {}) => {
    const response = await options(payload);
    assert.equal(response.statusCode, 200, response.body);
    return (response.json().options.allowCredentials as Array<{ id: string }>).map(item => item.id);
  };
  const refused = async () => { const response = await options({}); assert.equal(response.statusCode, 409); return response.json().error.code; };
  assert.equal(await refused(), 'passkey_required');
  await f.db.pool.query("INSERT INTO credentials(id,principal_id,kind,name,identifier) VALUES($1,$2,'passkey','Other','otherPasskey')",
    [other, owner.actor.id]);
  assert.equal(await refused(), 'wrapped_key_required');
  const wrappedKey = await wrap(owner.keys.privateKey, crypto.getRandomValues(new Uint8Array(32)), owner.actor.id);
  await f.db.pool.query(
    "INSERT INTO credentials(id,principal_id,kind,name,identifier,private_wrap) VALUES($1,$2,'passkey','Holding','holdingPasskey',$3)",
    [holding, owner.actor.id, wrappedKey]);
  assert.deepEqual(await offered(), ['holdingPasskey']);
  assert.deepEqual(await offered({ credentialId: other }), ['otherPasskey']);
  assert.equal((await options({ credentialId: randomUUID() })).statusCode, 404);
});

test('キーにも暗号鍵の包みを置き、そのキーで入ったセッションが包みを受け取る', async (t) => {
  const f = await fixture(),
    context = await createContext(f.config, { db: f.db, mailer: f.mailer }),
    app = await buildApp(context);
  t.after(async () => {
    await app.close();
    await f.close();
  });
  const owner = await f.person();
  const headers = { authorization: 'Bearer ' + owner.token };
  const issued = await app.inject({
    method: 'POST',
    url: `/api/principals/${owner.actor.id}/credentials`,
    headers,
    payload: { name: 'Laptop' },
  });
  assert.equal(issued.statusCode, 201);
  const { credential, token } = issued.json();
  const before = await app.inject({ url: '/api/session', headers: { authorization: 'Bearer ' + token } });
  assert.equal(before.json().credentialId, credential.id);
  assert.equal(before.json().wrappedKey, null);
  const unlock = crypto.getRandomValues(new Uint8Array(32));
  const wrappedKey = await wrap(owner.keys.privateKey, unlock, owner.actor.id);
  const placed = await app.inject({
    method: 'PUT',
    url: `/api/principals/${owner.actor.id}/credentials/${credential.id}/wrap`,
    headers,
    payload: { wrappedKey, publicKey: owner.keys.publicKey },
  });
  assert.equal(placed.statusCode, 200);
  const session = await app.inject({ url: '/api/session', headers: { authorization: 'Bearer ' + token } });
  assert.equal(session.json().wrappedKey, wrappedKey);
  assert.deepEqual(await unwrap(session.json().wrappedKey, unlock, owner.actor.id), owner.keys.privateKey);
  const missing = await app.inject({
    method: 'PUT',
    url: `/api/principals/${owner.actor.id}/credentials/${randomUUID()}/wrap`,
    headers,
    payload: { wrappedKey, publicKey: owner.keys.publicKey },
  });
  assert.equal(missing.statusCode, 404);
});

test('サインイン方法の名前を変更し、管理権限のないプリンシパルには変更させない', async (t) => {
  const f = await fixture(),
    context = await createContext(f.config, { db: f.db, mailer: f.mailer }),
    app = await buildApp(context);
  t.after(async () => {
    await app.close();
    await f.close();
  });
  const owner = await f.person('Owner'), other = await f.person('Other'), credentialId = randomUUID();
  await f.db.pool.query("INSERT INTO credentials(id,principal_id,kind,name,identifier) VALUES($1,$2,'passkey','Passkey',$3)",
    [credentialId, owner.actor.id, 'renamedPasskey']);
  const url = `/api/principals/${owner.actor.id}/credentials/${credentialId}`;
  const renamed = await app.inject({ method: 'PATCH', url, headers: { authorization: 'Bearer ' + owner.token },
    payload: { name: 'Work laptop' } });
  assert.equal(renamed.statusCode, 200, renamed.body);
  assert.equal(renamed.json().name, 'Work laptop');
  const listed = await app.inject({ url: `/api/principals/${owner.actor.id}/credentials`, headers: { authorization: 'Bearer ' + owner.token } });
  assert.equal(listed.json().items.find((item: { id: string }) => item.id === credentialId).name, 'Work laptop');
  const refused = await app.inject({ method: 'PATCH', url, headers: { authorization: 'Bearer ' + other.token },
    payload: { name: 'Taken over' } });
  assert.equal(refused.statusCode, 403, refused.body);
  const empty = await app.inject({ method: 'PATCH', url, headers: { authorization: 'Bearer ' + owner.token }, payload: { name: '' } });
  assert.equal(empty.statusCode, 400);
});

test('デバイスの依頼をブラウザで承認すると、デバイスがそのプリンシパルの鍵を受け取る', async (t) => {
  const f = await fixture(),
    context = await createContext(f.config, { db: f.db, mailer: f.mailer }),
    app = await buildApp(context);
  t.after(async () => {
    await app.close();
    await f.close();
  });
  const person = await f.person('Person');
  const headers = { authorization: 'Bearer ' + person.token };
  const device = await newEncryptionKey();
  const begun = await app.inject({ method: 'POST', url: '/api/auth/devices', payload: { name: 'Laptop', publicKey: device.publicKey } });
  assert.equal(begun.statusCode, 201, begun.body);
  const { id, code, poll, url } = begun.json();
  assert.match(code, /^[A-Z0-9]{8}$/);
  assert.equal(url, 'https://foundation.test/devices/' + id);
  const waiting = await app.inject({ url: `/api/auth/devices/${id}?poll=${poll}` });
  assert.deepEqual(waiting.json(), { state: 'pending', principalId: null, sealed: null });
  assert.equal((await app.inject({ url: `/api/auth/devices/${id}?poll=wrong` })).statusCode, 403);
  const shown = await app.inject({ url: '/api/auth/devices/' + id, headers });
  assert.equal(shown.json().name, 'Laptop');
  const wrongCode = await app.inject({ method: 'POST', url: `/api/auth/devices/${id}/approve`, headers, payload: { code: 'AAAAAAAA', principalId: person.actor.id } });
  assert.equal(wrongCode.statusCode, 400);
  const approved = await app.inject({ method: 'POST', url: `/api/auth/devices/${id}/approve`, headers, payload: { code, principalId: person.actor.id } });
  assert.equal(approved.statusCode, 200, approved.body);
  assert.equal(approved.json().state, 'approving');
  const issued = await app.inject({ method: 'POST', url: `/api/principals/${person.actor.id}/credentials`, headers, payload: { name: 'Laptop' } });
  const { credential, token } = issued.json();
  await app.inject({
    method: 'PUT',
    url: `/api/principals/${person.actor.id}/credentials/${credential.id}/wrap`,
    headers,
    payload: { wrappedKey: await wrap(person.keys.privateKey, encode(token), person.actor.id), publicKey: person.keys.publicKey },
  });
  const sealed = await seal(encode(token), [{ id, publicKey: device.publicKey }], 'device:' + id);
  const completed = await app.inject({ method: 'POST', url: `/api/auth/devices/${id}/complete`, headers, payload: { sealed } });
  assert.equal(completed.statusCode, 200, completed.body);
  const done = await app.inject({ url: `/api/auth/devices/${id}?poll=${poll}` });
  assert.equal(done.json().state, 'approved');
  assert.equal(done.json().principalId, person.actor.id);
  const received = decode(await open(done.json().sealed, device.privateKey, id, 'device:' + id));
  assert.equal(received, token);
  const session = await app.inject({ url: '/api/session', headers: { authorization: 'Bearer ' + received } });
  assert.equal(session.json().principal.id, person.actor.id);
  assert.deepEqual(await unwrap(session.json().wrappedKey, encode(received), person.actor.id), person.keys.privateKey);
  assert.equal((await app.inject({ url: `/api/auth/devices/${id}?poll=${poll}` })).statusCode, 404);
});

test('メールの確認後にアカウントを作成してセッションを開始し、同一オリジンの操作を受け入れる', async (t) => {
  const f = await fixture(),
    context = await createContext(f.config, { db: f.db, mailer: f.mailer }),
    app = await buildApp(context);
  t.after(async () => {
    await app.close();
    await f.close();
  });
  const requested = await app.inject({
    method: 'POST',
    url: '/api/auth/email',
    payload: { email: 'api@example.com' },
  });
  assert.equal(requested.statusCode, 200, requested.body);
  const fragment = new URLSearchParams(new URL(f.mailer.sent[0]!.link).hash.slice(1));
  const signed = await app.inject({
    method: 'POST',
    url: '/api/auth/email/verify',
    payload: { challengeId: fragment.get('challenge'), token: fragment.get('token') },
  });
  assert.equal(signed.statusCode, 200, signed.body);
  assert.equal(signed.cookies.some((cookie) => cookie.name === 'foundation_session'), false);
  assert.equal(signed.json().email, 'api@example.com');
  const registered = await app.inject({
    method: 'POST',
    url: '/api/auth/email/register',
    payload: { proof: signed.json().registrationProof, name: 'API person' },
  });
  assert.equal(registered.statusCode, 200, registered.body);
  const cookie = registered.cookies.find((cookie) => cookie.name === 'foundation_session')!;
  assert.ok(cookie);
  const headers = { cookie: cookie.name + '=' + cookie.value };
  const session = await app.inject({ url: '/api/session', headers });
  const principal = session.json().principal;
  assert.ok(principal.id);
  const cross = await app.inject({
    method: 'PATCH',
    url: '/api/principals/' + principal.id,
    headers: { ...headers, origin: 'https://other.example' },
    payload: { name: 'Changed' },
  });
  assert.equal(cross.statusCode, 403, cross.body);
  const changed = await app.inject({
    method: 'PATCH',
    url: '/api/principals/' + principal.id,
    headers: { ...headers, origin: f.config.origin },
    payload: { name: 'Renamed' },
  });
  assert.equal(changed.statusCode, 200, changed.body);
  assert.equal(changed.json().name, 'Renamed');
});

test('APIの入力を検証し、公開したOpenAPIに呼び出し方法を示す', async (t) => {
  const f = await fixture(),
    context = await createContext(f.config, { db: f.db, mailer: f.mailer }),
    app = await buildApp(context);
  t.after(async () => {
    await app.close();
    await f.close();
  });
  const bad = await app.inject({ method: 'POST', url: '/api/auth/enroll', payload: { name: '' } });
  assert.equal(bad.statusCode, 400, bad.body);
  const unauthorized = await app.inject({ url: '/api/principals' });
  assert.equal(unauthorized.statusCode, 401, unauthorized.body);
  const schema = await app.inject({ url: '/api/openapi.json' });
  assert.equal(schema.statusCode, 200, schema.body);
  assert.ok(schema.json().paths['/api/relations'].post.requestBody);
  assert.ok(schema.json().paths['/api/principals/{id}/principals'].post.requestBody);
});

test('URLで示した持ち主の下に、その持ち主のプリンシパルを作る', async (t) => {
  const f = await fixture(),
    context = await createContext(f.config, { db: f.db, mailer: f.mailer }),
    app = await buildApp(context);
  t.after(async () => {
    await app.close();
    await f.close();
  });
  const owner = await f.person('Project owner'), stranger = await f.person('Stranger');
  const created = await app.inject({ method: 'POST', url: '/api/principals/' + owner.actor.id + '/principals',
    headers: { authorization: 'Bearer ' + owner.token }, payload: { name: 'Owned project' } });
  assert.equal(created.statusCode, 201, created.body);
  assert.equal(created.json().name, 'Owned project');
  assert.equal(created.json().owner.id, owner.actor.id);
  const refused = await app.inject({ method: 'POST', url: '/api/principals/' + owner.actor.id + '/principals',
    headers: { authorization: 'Bearer ' + stranger.token }, payload: { name: 'Not my project' } });
  assert.equal(refused.statusCode, 403, refused.body);
});


test('回数の上限を超えた要求を、待つ時間を添えて断る', async (t) => {
  const f = await fixture(),
    app = await buildApp(await createContext(f.config, { db: f.db, mailer: f.mailer }));
  t.after(async () => {
    await app.close();
    await f.close();
  });
  const device = await newEncryptionKey();
  const begin = () => app.inject({ method: 'POST', url: '/api/auth/devices', payload: { name: 'Laptop', publicKey: device.publicKey } });
  for (let sent = 0; sent < 20; sent++) assert.equal((await begin()).statusCode, 201);
  const refused = await begin();
  assert.equal(refused.statusCode, 429, refused.body);
  assert.equal(refused.json().error.code, 'wait_before_retry');
  assert.ok(Number(refused.headers['retry-after']) > 0);
});

test('OAuthの応答は開始者のセッションと登録したブラウザでのみ受け付ける', async t => {
  const f = await flowFixture(); t.after(f.close);
  const app = await f.saveApp('google:oauth');
  const { flow, url } = await f.authorize({ methodId: 'google:oauth', appId: app.id });
  const state = new URL(url).searchParams.get('state')!;
  const callback = (cookies: Record<string, string>) => f.app.inject({ cookies, url: '/oauth/callback?state=' + state + '&code=secret' });
  const sealed = async () => (await f.db.one<{ sealed: unknown }>('SELECT sealed FROM oauth_relays WHERE id=$1', [flow.id]))!.sealed;
  const reject = async (cookies: Record<string, string>) => {
    const reply = await callback(cookies);
    assert.equal(reply.statusCode, 302);
    assert.equal(reply.headers.location, '/connections/complete?error=connection_expired');
    assert.equal(await sealed(), null);
  };
  await reject({});
  await reject({ foundation_session: f.stranger.token });
  const cookies = { foundation_session: f.owner.token, foundation_browser: randomUUID() };
  const register = async (browser: string) => {
    const reply = await f.app.inject({ method: 'POST', url: '/api/oauth/relays', headers: { origin: f.config.origin },
      cookies: { ...cookies, foundation_browser: browser }, payload: { id: flow.id, operationId: flow.operationId,
        stateDigest: await hash(state), expiresAt: new Date(Date.now() + 60_000).toISOString() } });
    assert.equal(reply.statusCode, 201, reply.body);
  };
  await register(cookies.foundation_browser);
  await reject({ foundation_session: f.owner.token });
  await reject({ ...cookies, foundation_browser: randomUUID() });
  await reject({ ...cookies, foundation_session: f.stranger.token });
  assert.equal((await callback(cookies)).headers.location, '/connections/complete?flow=' + flow.id + '&operation=' + flow.operationId);
  const received = await sealed();
  assert.ok(received);
  await register(cookies.foundation_browser);
  assert.deepEqual(await sealed(), received);
  await register(randomUUID());
  await reject(cookies);
});

test('委任を解除した後は委任先が開始した接続に所有者の認可応答を渡さない', async t => {
  const f = await flowFixture(); t.after(f.close);
  const id = randomUUID(), state = randomUUID(), api = f.api(f.delegate.token);
  const operation = await api.json<{ id: string }>('/api/operations', { method: 'POST', body: {
    name: 'connection.connect', input: { ownerId: f.owner.actor.id, methodId: 'google:oauth' },
    continuation: { kind: 'connection', id } } });
  await api.json('/api/oauth/relays', { method: 'POST', body: { id, operationId: operation.id,
    stateDigest: await hash(state), expiresAt: new Date(Date.now() + 60_000).toISOString() } });
  await f.relations.erase(f.owner.actor, { subjectId: f.delegate.actor.id, relation: 'delegate', objectId: f.owner.actor.id });
  const reply = await f.app.inject({ url: '/oauth/callback?state=' + state + '&code=secret', cookies: { foundation_session: f.owner.token } });
  assert.equal(reply.statusCode, 302);
  assert.equal(reply.headers.location, '/connections/complete?error=connection_expired');
  assert.equal((await f.db.one<{ sealed: unknown }>('SELECT sealed FROM oauth_relays WHERE id=$1', [id]))!.sealed, null);
});

test('接続の開始には所有者の作成権限、再接続には正しい所有者と更新権限が必要', async t => {
  const f = await flowFixture(); t.after(f.close);
  const start = (ownerId: string, connectionId?: string) => f.api(f.stranger.token).json('/api/operations', {
    method: 'POST', body: { name: 'connection.connect', input: { methodId: 'github:token', ownerId, connectionId },
      continuation: { kind: 'connection', id: randomUUID() } } });
  await assert.rejects(start(f.owner.actor.id), { status: 403, code: 'forbidden' });
  const saved = await f.saveConnection({ methodId: 'github:token', fields: { token: 'owner-token' } });
  await assert.rejects(start(f.stranger.actor.id, saved.id), { status: 409, code: 'operation_changed' });
  await assert.rejects(start(f.owner.actor.id, saved.id), { status: 403, code: 'forbidden' });
});
