import test from 'node:test';
import assert from 'node:assert/strict';
import { flowFixture } from './flow-support.js';
import { CatalogMethod, ItemData, ItemResource, listOf } from '../shared/contracts.js';
import { ConnectionMaterial, connectionLabels, connectionMetadata, keepsFields, sealedConnection } from '../shared/connections.js';
import { connectionMethod } from '../shared/connection-methods.js';
import { sealValues } from '../shared/custody.js';
import { decode, encode } from '../shared/encryption.js';

const view = async (f: Awaited<ReturnType<typeof flowFixture>>, id: string) => f.client.api.json('/api/resources/' + id, {}, ItemResource);

test('入力して作った接続は、入力した値を名前つきで持つアイテムになり、秘密の値だけを封じ、方法の出力の名前でも値の名前でもコマンドに渡す', async t => {
  const f = await flowFixture(); t.after(f.close);
  const saved = await f.saveConnection({ methodId: 'openai:api_key', name: 'OpenAI development',
    fields: { token: 'sk-entered', projectId: 'proj_development' } });
  const item = await view(f, saved.id);
  assert.deepEqual([item.data.method, item.data.values], ['openai:api_key',
    [{ name: 'token', hidden: true, bytes: 10 }, { name: 'projectId', hidden: false, text: 'proj_development' }]]);
  // Its readers see the connection its method gives: the method's name and outputs, and the services it reaches.
  assert.deepEqual([item.data.connection?.methodKind, item.data.connection?.state, item.data.connection?.outputs,
    item.data.connection?.services, item.data.connection?.fields],
  ['token', 'ready', ['OPENAI_API_KEY', 'OPENAI_PROJECT_ID', 'OPENAI_ORG_ID'], [{ id: 'openai', name: 'OpenAI' }], { projectId: 'proj_development' }]);
  const { content } = await f.client.read(saved.id);
  assert.deepEqual([content.values.map(value => value.name), content.metadata],
    [['token'], { values: item.data.values, method: 'openai:api_key' }]);
  const { environment } = await f.inputs([{ name: 'KEY', source: { id: saved.id, output: 'OPENAI_API_KEY' } },
    { name: 'PROJECT', source: { id: saved.id, output: 'OPENAI_PROJECT_ID' } }, { name: 'TOKEN', source: { id: saved.id, output: 'token' } }]);
  assert.deepEqual(environment, { KEY: 'sk-entered', PROJECT: 'proj_development', TOKEN: 'sk-entered' });
  await assert.rejects(f.inputs([{ name: 'OTHER', source: { id: saved.id, output: 'NO_SUCH_OUTPUT' } }]), /available connection output/);
  // Entered again, a value takes the place of the one before, and what is not entered again is kept.
  const again = await f.saveConnection({ methodId: 'openai:api_key', connectionId: saved.id, name: 'OpenAI development',
    fields: { token: '', projectId: 'proj_production' } });
  assert.equal(again.id, saved.id);
  assert.deepEqual((await f.inputs([{ name: 'KEY', source: { id: saved.id, output: 'OPENAI_API_KEY' } },
    { name: 'PROJECT', source: { id: saved.id, output: 'OPENAI_PROJECT_ID' } }])).environment, { KEY: 'sk-entered', PROJECT: 'proj_production' });
});

test('文書の中のアカウントを、見せる値として持つ', async t => {
  const f = await flowFixture(); t.after(f.close);
  const credentials = JSON.stringify({ type: 'service_account', client_email: 'robot@example-project.iam.gserviceaccount.com' });
  const saved = await f.saveConnection({ methodId: 'google:service_account', fields: { credentials } });
  const item = await view(f, saved.id);
  assert.deepEqual(item.data.values, [{ name: 'credentials', hidden: true, bytes: encode(credentials).byteLength },
    { name: 'account', hidden: false, text: 'robot@example-project.iam.gserviceaccount.com' }]);
  assert.equal(item.data.connection?.account, 'robot@example-project.iam.gserviceaccount.com');
});

test('1つの文書として持っていた入力式の接続を、持ち主の端末が値を持つアイテムに持ち替え、同じIDで同じ出力を渡す', async t => {
  const f = await flowFixture(); t.after(f.close);
  // As it was kept before: what was entered for the method is one sealed document, beside the facts of a connection.
  const entered = ConnectionMaterial.parse({ format: 3, methodId: 'openai:api_key', method: await f.method('openai:api_key'),
    generation: crypto.randomUUID(), appId: null, appGeneration: null, fields: { token: 'sk-document', projectId: 'proj_document' } });
  const before = await f.client.saveConnection({ id: crypto.randomUUID(), ownerId: f.owner.actor.id }, 'OpenAI', sealedConnection(entered),
    await connectionMetadata(entered), { labels: connectionLabels(entered) });
  const app = await f.saveApp('github:oauth');
  const tokens = await f.client.saveConnection({ id: crypto.randomUUID(), ownerId: f.owner.actor.id }, 'GitHub', encode('tokens'), {
    state: 'ready', methodId: 'github:oauth', methodKind: 'oauth', appId: app.id, generation: crypto.randomUUID(),
    accountId: 'account-1', accountVerified: true, scopes: [], scopesStatus: 'reported', outputs: ['GITHUB_TOKEN'] },
  { labels: { account: 'GitHub account' } });
  const key = async () => (await f.inputs([{ name: 'KEY', source: { id: before.id, output: 'OPENAI_API_KEY' } }])).environment.KEY;
  assert.equal(await key(), 'sk-document');
  assert.deepEqual(await f.client.keepEnteredAsValues(), [before.id]);
  assert.deepEqual(await f.client.keepEnteredAsValues(), []);
  const item = await view(f, before.id);
  assert.deepEqual([item.name, item.data.method, item.data.values, item.data.connection?.outputs], ['OpenAI', 'openai:api_key',
    [{ name: 'token', hidden: true, bytes: 11 }, { name: 'projectId', hidden: false, text: 'proj_document' }],
    ['OPENAI_API_KEY', 'OPENAI_PROJECT_ID', 'OPENAI_ORG_ID']]);
  assert.equal(await key(), 'sk-document');
  // Tokens Foundation keeps for a connection stay its one hidden value.
  assert.deepEqual(ItemData.parse((await f.client.read(tokens.id)).content.metadata).values, [{ name: 'connection', hidden: true, bytes: 6 }]);
});

test('入力した値を持つアイテムは、方法の秘密の値を見せる値にせず、値を入力する方法だけを名指す', async t => {
  const f = await flowFixture(); t.after(f.close);
  const recipients = await f.client.recipients({ id: crypto.randomUUID(), ownerId: f.owner.actor.id }, false);
  const put = async (method: string, values: Array<{ name: string; hidden: boolean; text: string }>) => {
    const id = crypto.randomUUID(), hidden = values.filter(value => value.hidden);
    const content = await sealValues(hidden.map(value => ({ name: value.name, bytes: encode(value.text) })), recipients, 1,
      { method, values: values.map(value => value.hidden ? { name: value.name, hidden: true, bytes: encode(value.text).byteLength }
        : { name: value.name, hidden: false, text: value.text }) });
    return f.client.api.json('/api/resources/' + id + '/custody', { method: 'PUT',
      body: { id, name: 'Entered by hand', ownerId: f.owner.actor.id, content } }, ItemResource);
  };
  await assert.rejects(put('openai:api_key', [{ name: 'token', hidden: false, text: 'sk-shown' }]), { code: 'invalid_metadata' });
  await assert.rejects(put('github:oauth', [{ name: 'token', hidden: true, text: 'sk-hidden' }]), { code: 'wrong_method' });
  await assert.rejects(put('no:such-method', [{ name: 'token', hidden: true, text: 'sk-hidden' }]), { code: 'wrong_method' });
  // Values of names the method does not ask for are kept with it, and a command takes them by name.
  const kept = await put('openai:api_key', [{ name: 'token', hidden: true, text: 'sk-hidden' }, { name: 'note', hidden: false, text: 'for tests' }]);
  assert.equal(kept.data.connection?.methodId, 'openai:api_key');
  assert.deepEqual((await f.inputs([{ name: 'KEY', source: { id: kept.id, output: 'OPENAI_API_KEY' } },
    { name: 'NOTE', source: { id: kept.id, output: 'note' } }])).environment, { KEY: 'sk-hidden', NOTE: 'for tests' });
  assert.equal(decode((await f.client.itemValue((await f.client.read(kept.id)).content, 'token')).bytes), 'sk-hidden');
});

test('値を入力する方法のどれで持っていた接続も、値を持つアイテムに持ち替えたあと、入力した値と入力しなかった項目の扱いを変えずに同じ出力を渡す', { timeout: 240_000 }, async () => {
  const document = (pointer: string) => JSON.stringify({ type: 'service_account',
    ...pointer.split('/').slice(1).reduceRight<unknown>((inner, key) => ({ [key]: inner }), 'robot@example.test') as object });
  // A value each field accepts: the first of these its pattern matches.
  const samples = (name: string) => ['entered-' + name, 'example.atlassian.net', 'https://storage.example.test', 'example.cybozu.com', '2222',
    '-----BEGIN OPENSSH PRIVATE KEY-----\nentered\n-----END OPENSSH PRIVATE KEY-----', 'sbp_entered', 'tskey-api-entered'];
  // The methods a few at a time, each few against a server of their own, so that none waits on the server's request limit.
  let checked = 0;
  for (let from = 0; ; from += 4) {
    const f = await flowFixture();
    try {
      const catalog = await f.client.api.json('/api/connection-methods', {}, listOf(CatalogMethod));
      const methods = catalog.items.filter(item => keepsFields(item));
      if (from >= methods.length) { assert.ok(methods.length > 50 && checked > methods.length); break; }
      const kept = [];
      for (const { id: methodId, builtin: _builtin, availability: _availability, registration: _registration, defaultName: _defaultName,
        ...method } of methods.slice(from, from + 4)) {
        if (!keepsFields(method)) continue;
        const account = method.kind === 'token' ? method.config.account : undefined, definitions = method.config.fields;
        const sample = (field: (typeof definitions)[number]) => {
          if (field.name === account?.field) return document(account.pointer);
          if (field.choices) return field.choices[0]!.value;
          const value = samples(field.name).find(value => !field.pattern || new RegExp(field.pattern, 'u').test(value));
          assert.ok(value, methodId + ' ' + field.name + ' ' + field.pattern);
          return value;
        };
        const all = Object.fromEntries(definitions.map(field => [field.name, sample(field)]));
        // A field that depends on another is entered only while the other holds what it asks for.
        const active = (field: (typeof definitions)[number]) => !field.when || field.when.values.includes(all[field.when.field]!);
        const must = (field: (typeof definitions)[number]) => field.name === account?.field ||
          field.required !== false && field.defaultValue === undefined || definitions.some(other => other.when?.field === field.name);
        // Entered in full; with only what must be entered, as a command leaves the rest out; and with what may be left
        // empty kept empty, as a form does.
        const entries = [
          definitions.filter(active).map(field => [field.name, all[field.name]!]),
          definitions.filter(field => active(field) && must(field)).map(field => [field.name, all[field.name]!]),
          definitions.filter(field => active(field) && (must(field) || field.required === false))
            .map(field => [field.name, must(field) ? all[field.name]! : '']),
        ];
        // An item keeps at least one value, so a connection for which nothing was entered has nothing to keep that way.
        for (const fields of new Map(entries.filter(list => list.some(([, value]) => value))
          .map(list => [JSON.stringify(list), Object.fromEntries(list) as Record<string, string>])).values()) {
          const state = ConnectionMaterial.parse({ format: 3, methodId, method, generation: crypto.randomUUID(), appId: null, appGeneration: null, fields });
          const saved = await f.client.saveConnection({ id: crypto.randomUUID(), ownerId: f.owner.actor.id }, method.name, sealedConnection(state),
            await connectionMetadata(state), { labels: connectionLabels(state) });
          kept.push({ id: saved.id, methodId, method, fields });
        }
      }
      const given = async ({ id, method }: (typeof kept)[number]) => {
        const state = await f.client.connection(id), outputs: Record<string, string> = {};
        for (const output of connectionMethod(method).outputs) {
          try { outputs[output] = (await f.inputs([{ name: 'VALUE', source: { id, output } }])).environment.VALUE!; }
          catch (error) { outputs[output] = 'refused: ' + (error instanceof Error ? error.message : String(error)); }
        }
        return { entered: Object.fromEntries(Object.entries(state.fields ?? {}).filter(([, value]) => value)), outputs };
      };
      const before = [];
      for (const connection of kept) before.push(await given(connection));
      assert.deepEqual(before.map(({ entered }) => entered),
        kept.map(({ fields }) => Object.fromEntries(Object.entries(fields).filter(([, value]) => value))));
      const moved = await f.client.keepEnteredAsValues();
      assert.deepEqual(kept.filter(({ id }) => !moved.includes(id)).map(({ methodId, fields }) => [methodId, Object.keys(fields)]), []);
      assert.equal(moved.length, kept.length);
      for (const [index, connection] of kept.entries()) {
        const item = await view(f, connection.id);
        assert.equal(item.data.method, connection.methodId);
        assert.deepEqual(await given(connection), before[index], connection.methodId + ' ' + JSON.stringify(Object.keys(connection.fields)));
        // Only what the method shows, and the account a document names, is read without opening the item.
        for (const value of item.data.values) assert.ok(value.hidden || value.name === 'account' ||
          connection.method.config.fields.some(field => field.name === value.name && field.secret === false), connection.methodId + ' ' + value.name);
      }
      checked += kept.length;
    } finally { await f.close(); }
  }
});
