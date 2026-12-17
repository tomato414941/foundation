import test from 'node:test';
import assert from 'node:assert/strict';
import { flowFixture, jsonResponse } from './flow-support.js';
import { CatalogEntry, CatalogMethod, Resource, holdsConnection, ItemData, listOf } from '../shared/contracts.js';
import { canonical } from '../shared/digest.js';
import { encode } from '../shared/encryption.js';

test('OVHcloudのアプリ認証を保存し選んだAPI接続先へのHTTP実行でトークンを再取得する', async t => {
  for (const [apiRegion, tokenUrl, apiBaseUrl] of [
    ['eu', 'https://www.ovh.com/auth/oauth2/token', 'https://eu.api.ovh.com/1.0'],
    ['ca', 'https://ca.ovh.com/auth/oauth2/token', 'https://ca.api.ovh.com/1.0'],
    ['us', 'https://us.ovhcloud.com/auth/oauth2/token', 'https://api.us.ovhcloud.com/1.0'],
  ] as const) await t.test(apiRegion, async t => {
    const methodId = 'ovh:client_credentials';
    let grants = 0;
    const f = await flowFixture(request => {
      if (request.url === tokenUrl) {
        const form = new URLSearchParams(String(request.body));
        assert.equal(form.get('grant_type'), 'client_credentials');
        assert.equal(form.get('client_id'), 'application-id');
        assert.equal(form.get('client_secret'), 'application-secret');
        assert.equal(form.get('scope'), 'all');
        return jsonResponse({ access_token: 'ovh-access-' + ++grants, token_type: 'Bearer', expires_in: 10, scope: 'all' });
      }
      assert.equal(request.url, apiBaseUrl + '/vps');
      assert.equal(request.headers?.authorization, 'Bearer ovh-access-1');
      return jsonResponse(['vps-test']);
    }); t.after(f.close);
    const application = await f.saveApp(methodId, 'Application', { apiRegion });
    const saved = await f.saveConnection({ methodId, appId: application.id });
    assert.equal((await f.http(saved.id, 'OVH_ACCESS_TOKEN', apiBaseUrl + '/vps'))?.ok, true);
    const renewed = await f.client.read(saved.id);
    assert.ok(renewed.content.revision > 1);
    const current = await f.client.api.json('/api/resources/' + saved.id, {}, Resource);
    if (holdsConnection(current)) {
      assert.deepEqual(current.data.connection.fields, { apiRegion });
      assert.equal(current.data.connection.settings.find(setting => setting.name === 'apiRegion')?.value, apiRegion.toUpperCase());
    }
    assert.equal(grants, 1);
  });
});

test('接続のAPI区分を維持し、アプリの設定が変わった場合は再接続を要求する', async t => {
  let grants = 0;
  const f = await flowFixture(() => {
    grants++;
    return jsonResponse({ access_token: 'fixed-region-token', token_type: 'Bearer', expires_in: 10, scope: 'all' });
  }); t.after(f.close);
  const application = await f.saveApp('ovh:client_credentials', 'OVH application', { apiRegion: 'ca' });
  const connection = await f.saveConnection({ methodId: 'ovh:client_credentials', appId: application.id }), previous = await f.client.read(application.id);
  const material = await f.client.application(previous.content);
  const changed = { ...material, fields: { apiRegion: 'eu' } };
  const appData = ItemData.parse(previous.content.metadata);
  if (appData.kind !== 'application') throw new Error('Expected an application.');
  await f.client.saveApplication({ id: application.id, ownerId: application.ownerId }, application.name, encode(canonical(changed)),
    { ...appData.application, fields: { apiRegion: 'eu' } }, { previous });
  const result = await f.http(connection.id, 'OVH_ACCESS_TOKEN');
  assert.equal(result?.ok, false);
  assert.equal(result?.error?.code, 'app_changed');
});

test('Shopifyのアプリ認証を保存し、利用時にトークンを取得する', async t => {
  let grants = 0;
  const f = await flowFixture(request => {
    if (request.url.endsWith('/admin/oauth/access_token')) {
      const form = new URLSearchParams(String(request.body));
      assert.equal(form.get('grant_type'), 'client_credentials');
      assert.equal(form.get('client_id'), 'application-id');
      return jsonResponse({ access_token: 'shopify-access-' + ++grants, expires_in: 10, scope: 'read_products' });
    }
    if (request.url.endsWith('/graphql.json')) return jsonResponse({ data: { shop: {
      id: 'gid://shopify/Shop/1', name: 'My shop', myshopifyDomain: 'example.myshopify.com',
    } } });
    return jsonResponse({ ok: true });
  }); t.after(f.close);
  const shopify = f.context.catalog.list().find(item => item.id === 'shopify')!;
  assert.deepEqual(Object.values(shopify.methods).map(method => method.id),
    ['shopify:oauth', 'shopify:client_credentials', 'shopify:token']);
  const method = shopify.methods.client_credentials!;
  assert.equal(method.availability, 'app-required');
  const application = await f.saveApp(method.id, 'Shopify app', { shop: 'example' });
  const saved = await f.saveConnection({ methodId: method.id, appId: application.id });
  assert.equal((await f.http(saved.id, 'SHOPIFY_ACCESS_TOKEN'))?.ok, true);
  assert.equal(f.requests.at(-1)!.headers.authorization, 'Bearer shopify-access-1');
  const renewed = await f.client.read(saved.id);
  assert.ok(renewed.content.revision > 1);
  assert.equal(grants, 1);
});

test('接続先で使うOAuthアプリを接続方法に結び付けて確認する', async t => {
  const f = await flowFixture(); t.after(f.close);
  const application = await f.saveApp('google:oauth');
  await assert.rejects(f.authorize({ methodId: 'render:oauth', appId: application.id }), /application for this connection method/);
});

test('汎用OAuthテンプレートはアプリの暗号化側だけにURLを保持し、危険なURLを拒み、PKCE付き認可と更新に使う', async t => {
  let tokenCalls = 0;
  const authorizeUrl = 'https://auth.example/oauth/authorize';
  const tokenUrl = 'https://auth.example/oauth/token';
  const f = await flowFixture(request => {
    if (request.url === tokenUrl) {
      tokenCalls++;
      const form = new URLSearchParams(String(request.body));
      assert.equal(form.get('client_id'), 'generic-client');
      assert.equal(form.get('client_secret'), 'generic-secret');
      if (form.get('grant_type') === 'authorization_code') {
        assert.equal(form.get('code'), 'generic-code');
        assert.ok(form.get('code_verifier'));
        return jsonResponse({ access_token: 'generic-access-1', refresh_token: 'generic-refresh-1', token_type: 'Bearer', expires_in: 10 });
      }
      assert.equal(form.get('grant_type'), 'refresh_token');
      assert.equal(form.get('refresh_token'), 'generic-refresh-1');
      return jsonResponse({ access_token: 'generic-access-2', refresh_token: 'generic-refresh-2', token_type: 'Bearer', expires_in: 3600 });
    }
    if (request.url === 'https://api.example/v1/me') {
      assert.equal(request.headers?.authorization, 'Bearer generic-access-2');
      return jsonResponse({ ok: true });
    }
    throw new Error('Unexpected request URL: ' + request.url);
  }); t.after(f.close);

  const methods = await f.client.api.json('/api/connection-methods', {}, listOf(CatalogMethod));
  const generic = methods.items.find(item => item.id === 'http:oauth');
  assert.ok(generic);
  assert.equal(generic.kind, 'oauth');
  assert.equal(generic.availability, 'app-required');
  const catalog = await f.client.api.json('/api/catalog', {}, listOf(CatalogEntry));
  assert.equal(catalog.items.some(entry => Object.values(entry.methods).some(method => method.id === 'http:oauth')), false);

  // Plaintext input.fields containing secret URLs must be rejected by the server.
  await assert.rejects(f.client.api.json('/api/operations', { method: 'POST', body: {
    name: 'app.save', input: { ownerId: f.owner.actor.id, name: 'Plaintext URLs', methodId: 'http:oauth',
      clientId: 'generic-client', fields: { authorizeUrl, tokenUrl } },
  } }), { code: 'encrypted_input_required' });

  // Unsafe URLs are rejected immediately when saving the application.
  for (const [bad, code] of [
    ['http://auth.example/oauth/authorize', 'invalid_field'],
    ['https://localhost/oauth/authorize', 'invalid_service_url'],
    ['https://127.0.0.1/oauth/authorize', 'invalid_service_url'],
    ['https://169.254.169.254/oauth/authorize', 'invalid_service_url'],
    ['https://user:pass@auth.example/oauth/authorize', 'invalid_service_url'],
    ['https://auth.example:8443/oauth/authorize', 'invalid_service_url'],
  ] as const) {
    await assert.rejects(f.operations.perform({
      name: 'app.save', input: { ownerId: f.owner.actor.id, name: 'Bad URL', methodId: 'http:oauth', clientId: 'generic-client' },
    }, { clientSecret: 'generic-secret', fields: { authorizeUrl: bad, tokenUrl } }), { code });
  }

  // Save the application with valid HTTPS URLs: plaintext metadata keeps no URLs.
  const savedApp = await f.operations.perform({
    name: 'app.save', input: { ownerId: f.owner.actor.id, name: 'Generic OAuth App', methodId: 'http:oauth', clientId: 'generic-client' },
  }, { clientSecret: 'generic-secret', fields: { authorizeUrl, tokenUrl } });
  assert.equal('kind' in savedApp && savedApp.kind, 'saved');
  if (!('kind' in savedApp) || savedApp.kind !== 'saved') return;
  assert.equal(savedApp.resource.data.kind, 'application');
  if (savedApp.resource.data.kind !== 'application') return;
  assert.deepEqual(savedApp.resource.data.application.fields, {});

  // Connection-level fields cannot override the application's sealed authorizeUrl / tokenUrl.
  const started = await f.operations.perform({
    name: 'connection.connect', input: { ownerId: f.owner.actor.id, name: 'Generic connection', methodId: 'http:oauth', appId: savedApp.resource.id },
  }, { fields: { authorizeUrl: 'https://evil.example/authorize', tokenUrl: 'https://evil.example/token' } });
  assert.equal('kind' in started && started.kind, 'authorize');
  if (!('kind' in started) || started.kind !== 'authorize') return;
  const auth = new URL(started.url);
  assert.equal(auth.origin + auth.pathname, authorizeUrl);
  assert.equal(auth.searchParams.get('client_id'), 'generic-client');
  assert.equal(auth.searchParams.get('code_challenge_method'), 'S256');
  assert.ok(auth.searchParams.get('code_challenge'));
  const callback = await f.app.inject({ method: 'GET', cookies: { foundation_session: f.owner.token },
    url: '/oauth/callback?code=generic-code&state=' + encodeURIComponent(auth.searchParams.get('state')!) });
  assert.equal(callback.statusCode, 302, callback.body);
  const finished = await f.saved(started.flow.id);
  assert.equal(tokenCalls, 1);

  // Token refresh uses the sealed tokenUrl as well.
  assert.equal((await f.http(finished.id, 'ACCESS_TOKEN', 'https://api.example/v1/me'))?.ok, true);
  assert.equal(tokenCalls, 2);
});
