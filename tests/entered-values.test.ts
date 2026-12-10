import test from 'node:test';
import assert from 'node:assert/strict';
import { flowFixture } from './flow-support.js';
import { CatalogMethod, ItemResource, listOf } from '../shared/contracts.js';
import { keepsFields } from '../shared/connections.js';
import { connectionMethod } from '../shared/connection-methods.js';
import { sealValues } from '../shared/custody.js';
import { decode, encode } from '../shared/encryption.js';

const view = async (f: Awaited<ReturnType<typeof flowFixture>>, id: string) => f.client.api.json('/api/resources/' + id, {}, ItemResource);

test('入力して作った接続は、入力した値を名前つきで持つアイテムになり、秘密の値だけを封じ、方法の出力の名前でも値の名前でもコマンドに渡す', async t => {
  const f = await flowFixture(); t.after(f.close);
  const saved = await f.saveConnection({ methodId: 'openai:api_key', name: 'OpenAI development',
    fields: { token: 'sk-entered', projectId: 'proj_development' } });
  const item = await view(f, saved.id);
  assert.equal(item.data.kind, 'connection');
  if (item.data.kind !== 'connection') return;
  assert.deepEqual([item.data.connection.kind, item.data.connection.methodId, item.data.values], ['entered', 'openai:api_key',
    [{ name: 'token', hidden: true, bytes: 10 }, { name: 'projectId', hidden: false, text: 'proj_development' }]]);
  // Its readers see the connection its method gives: the method's name and outputs, and the services it reaches.
  assert.deepEqual([item.data.connection.methodKind, item.data.connection.outputs,
    item.data.connection.services, item.data.connection.fields],
  ['token', ['OPENAI_API_KEY', 'OPENAI_PROJECT_ID', 'OPENAI_ORG_ID'], [{ id: 'openai', name: 'OpenAI' }], { projectId: 'proj_development' }]);
  const { content } = await f.client.read(saved.id);
  assert.deepEqual([content.values.map(value => value.name), content.metadata],
    [['token'], { kind: 'connection', values: item.data.values, connection: { kind: 'entered', methodId: 'openai:api_key' } }]);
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
  assert.equal(item.data.kind, 'connection');
  if (item.data.kind !== 'connection') return;
  assert.equal(item.data.connection.account, 'robot@example-project.iam.gserviceaccount.com');
});

test('入力した値を持つ接続は、方法が決めた項目と秘密・公開の別と必須項目を守り、あとから種類を変えない', async t => {
  const f = await flowFixture(); t.after(f.close);
  const recipients = await f.client.recipients({ id: crypto.randomUUID(), ownerId: f.owner.actor.id }, false);
  const put = async (method: string | undefined, values: Array<{ name: string; hidden: boolean; text: string }>,
    existing?: { id: string; version: number; revision: number }) => {
    const id = existing?.id ?? crypto.randomUUID(), hidden = values.filter(value => value.hidden);
    const content = await sealValues(hidden.map(value => ({ name: value.name, bytes: encode(value.text) })), recipients,
      (existing?.revision ?? 0) + 1,
      { ...(method ? { kind: 'connection', connection: { kind: 'entered', methodId: method } } : { kind: 'values' }),
        values: values.map(value => value.hidden ? { name: value.name, hidden: true, bytes: encode(value.text).byteLength }
          : { name: value.name, hidden: false, text: value.text }) });
    return f.client.api.json('/api/resources/' + id + '/custody', { method: 'PUT',
      body: { id, name: 'Entered by hand', ownerId: f.owner.actor.id, content,
        ...(existing ? { version: existing.version } : {}) } }, ItemResource);
  };
  await assert.rejects(put('openai:api_key', [{ name: 'token', hidden: false, text: 'sk-shown' }]), { code: 'invalid_metadata' });
  await assert.rejects(put('openai:api_key', [{ name: 'token', hidden: true, text: 'sk-hidden' }, { name: 'projectId', hidden: true, text: 'proj_hidden' }]), { code: 'invalid_metadata' });
  await assert.rejects(put('openai:api_key', [{ name: 'projectId', hidden: false, text: 'proj_only' }]), { code: 'missing_field' });
  await assert.rejects(put('openai:api_key', [{ name: 'token', hidden: true, text: 'sk-hidden' }, { name: 'note', hidden: false, text: 'for tests' }]), { code: 'invalid_metadata' });
  await assert.rejects(put('github:oauth', [{ name: 'token', hidden: true, text: 'sk-hidden' }]), { code: 'wrong_method' });
  await assert.rejects(put('no:such-method', [{ name: 'token', hidden: true, text: 'sk-hidden' }]), { code: 'wrong_method' });
  const kept = await put('openai:api_key', [{ name: 'token', hidden: true, text: 'sk-hidden' }, { name: 'projectId', hidden: false, text: 'proj_dev' }]);
  assert.equal(kept.data.kind, 'connection');
  if (kept.data.kind !== 'connection') return;
  assert.equal(kept.data.connection.methodId, 'openai:api_key');
  assert.equal(decode((await f.client.itemValue((await f.client.read(kept.id)).content, 'token')).bytes), 'sk-hidden');
  // An existing entered connection stays a connection, and an existing plain item stays plain values.
  await assert.rejects(put(undefined, [{ name: 'token', hidden: true, text: 'sk-hidden' }],
    { id: kept.id, version: kept.version, revision: 1 }), { code: 'wrong_resource' });
  const plain = await put(undefined, [{ name: 'token', hidden: true, text: 'plain-secret' }]);
  await assert.rejects(put('openai:api_key', [{ name: 'token', hidden: true, text: 'plain-secret' }],
    { id: plain.id, version: plain.version, revision: 1 }), { code: 'wrong_resource' });
});

test('方法の既定値がある項目の値を持たないアイテムは、既定値を値として持つアイテムと同じ出力を渡す', async t => {
  const f = await flowFixture(); t.after(f.close);
  const catalog = await f.client.api.json('/api/connection-methods', {}, listOf(CatalogMethod));
  // A value each field accepts: the first of these its pattern matches.
  const samples = (name: string) => ['entered-' + name, 'https://storage.example.test', '2222',
    '-----BEGIN OPENSSH PRIVATE KEY-----\nentered\n-----END OPENSSH PRIVATE KEY-----'];
  const checked = [];
  for (const method of catalog.items) {
    if (!keepsFields(method) || !method.config.fields.some(field => field.defaultValue)) continue;
    const definitions = method.config.fields;
    const all = Object.fromEntries(definitions.map(field => {
      const value = field.defaultValue || field.choices?.[0]!.value ||
        samples(field.name).find(value => !field.pattern || new RegExp(field.pattern, 'u').test(value));
      assert.ok(value, method.id + ' ' + field.name);
      return [field.name, value];
    }));
    // A field that depends on another is entered only while the other holds what it asks for.
    const active = definitions.filter(field => !field.when || field.when.values.includes(all[field.when.field]!));
    // Kept as `foundation keep --method` keeps them: only the values named, with nothing filled in for the rest.
    const given = async (fields: Record<string, string>) => {
      const saved = await f.client.saveItem({ id: crypto.randomUUID(), ownerId: f.owner.actor.id }, method.name,
        active.flatMap(field => fields[field.name] === undefined ? [] : field.secret === false
          ? [{ name: field.name, hidden: false as const, text: fields[field.name]! }]
          : [{ name: field.name, hidden: true as const, bytes: encode(fields[field.name]!) }]), { method: method.id });
      const outputs: Record<string, string> = {};
      for (const output of connectionMethod(method).outputs) {
        // An output a method gives as a file is not in the environment.
        try { outputs[output] = String((await f.inputs([{ name: 'VALUE', source: { id: saved.id, output } }])).environment.VALUE); }
        catch (error) { outputs[output] = 'refused: ' + (error instanceof Error ? error.message : String(error)); }
      }
      return outputs;
    };
    const must = Object.fromEntries(active.filter(field => field.required !== false && !field.defaultValue).map(field => [field.name, all[field.name]!]));
    const left = await given(must);
    assert.deepEqual(left, await given({ ...must, ...Object.fromEntries(active.filter(field => field.defaultValue).map(field => [field.name, field.defaultValue!])) }),
      method.id);
    assert.ok(!Object.values(left).some(value => value.includes('required service fields')), method.id);
    if (method.id === 'ssh:key') assert.equal(left.SSH_PORT, '22');
    checked.push(method.id);
  }
  assert.ok(checked.includes('ssh:key') && checked.length > 2);
});
