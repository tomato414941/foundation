import test from 'node:test';
import assert from 'node:assert/strict';
import { flowFixture } from './flow-support.js';

test('同じ所有者が同名のOpenAI接続を複数保存し、選んだキーだけを更新して使用する', async t => {
  for (const [method, field, output, path] of [
    ['api_key', 'token', 'OPENAI_API_KEY', '/models'],
    ['admin_key', 'adminKey', 'OPENAI_ADMIN_KEY', '/organization/projects'],
  ] as const) await t.test(method, async t => {
    const f = await flowFixture();
    t.after(f.close);
    const connections = [];
    for (const key of ['first-key', 'second-key']) {
      connections.push(await f.saveConnection({ methodId: 'openai:' + method, name: 'OpenAI', fields: { [field]: key } }));
    }
    assert.notEqual(connections[0]!.id, connections[1]!.id);
    const updated = await f.saveConnection({ methodId: 'openai:' + method, connectionId: connections[0]!.id,
      name: 'OpenAI', fields: { [field]: 'updated-first-key' } });
    assert.equal(updated.id, connections[0]!.id);
    for (const connection of connections) {
      assert.equal((await f.http(connection.id, output, 'https://api.openai.com/v1' + path))?.ok, true);
    }
    assert.deepEqual(f.requests.map(request => request.headers.authorization), ['Bearer updated-first-key', 'Bearer second-key']);
  });
});

test('OpenAIのキーと任意のプロジェクト・組織を手元のコマンドへ渡す', async t => {
  for (const specified of [true, false]) await t.test(specified ? '接続先を指定する' : '接続先を省略する', async t => {
    const f = await flowFixture();
    t.after(f.close);
    const connection = await f.saveConnection({ methodId: 'openai:api_key', fields: {
      token: 'model-test-key', ...(specified ? { projectId: 'proj_test', organizationId: 'org-test' } : {}),
    } });
    const expected = { OPENAI_API_KEY: 'model-test-key', OPENAI_PROJECT_ID: specified ? 'proj_test' : '',
      OPENAI_ORG_ID: specified ? 'org-test' : '' };
    const used = await f.inputs(Object.keys(expected).map(name => ({ name, source: { id: connection.id, output: name } })));
    assert.deepEqual(used.environment, expected);
  });
});
