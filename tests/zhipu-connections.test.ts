import test from 'node:test';
import assert from 'node:assert/strict';
import { holdsConnection } from '../shared/contracts.js';
import { connectionConsole } from '../shared/connection-fields.js';
import { flowFixture } from './flow-support.js';

const cases = [
  {
    methodId: 'zhipu:api_key',
    platform: 'zai',
    consoleUrl: 'https://z.ai/manage-apikey/apikey-list',
    outputs: (token: string) => ({
      ZHIPU_API_KEY: token,
      ZAI_API_KEY: token,
      ZHIPU_API_BASE_URL: 'https://api.z.ai/api/paas/v4',
    }),
  },
  {
    methodId: 'zhipu:api_key',
    platform: 'bigmodel',
    consoleUrl: 'https://open.bigmodel.cn/usercenter/proj-mgmt/apikeys',
    outputs: (token: string) => ({
      ZHIPU_API_KEY: token,
      ZAI_API_KEY: token,
      ZHIPU_API_BASE_URL: 'https://open.bigmodel.cn/api/paas/v4',
    }),
  },
  {
    methodId: 'zhipu:coding_plan',
    platform: 'zai',
    consoleUrl: 'https://z.ai/manage-apikey/apikey-list',
    outputs: (token: string) => ({
      ZHIPU_API_KEY: token,
      ZAI_API_KEY: token,
      ZHIPU_API_BASE_URL: 'https://api.z.ai/api/coding/paas/v4',
      ZHIPU_ANTHROPIC_BASE_URL: 'https://api.z.ai/api/anthropic',
    }),
  },
  {
    methodId: 'zhipu:coding_plan',
    platform: 'bigmodel',
    consoleUrl: 'https://open.bigmodel.cn/usercenter/proj-mgmt/apikeys',
    outputs: (token: string) => ({
      ZHIPU_API_KEY: token,
      ZAI_API_KEY: token,
      ZHIPU_API_BASE_URL: 'https://open.bigmodel.cn/api/coding/paas/v4',
      ZHIPU_ANTHROPIC_BASE_URL: 'https://open.bigmodel.cn/api/anthropic',
    }),
  },
] as const;

test('ZhipuのModel APIとGLM Coding PlanのAPIキーをプラットフォームごとに暗号化して保存し、対応する管理画面URLと出力値を返す', async t => {
  for (const scenario of cases) {
    await t.test(`${scenario.methodId} (${scenario.platform})`, async t => {
      const f = await flowFixture();
      t.after(f.close);
      const firstKey = `first-${scenario.platform}-secret-key`;
      const saved = await f.saveConnection({ methodId: scenario.methodId,
        fields: { platform: scenario.platform, token: firstKey } });
      assert.ok(holdsConnection(saved));
      if (!holdsConnection(saved)) return;
      assert.deepEqual(saved.data.connection.services, [{ id: 'zhipu', name: 'Zhipu' }]);
      assert.deepEqual(saved.data.connection.fields, { platform: scenario.platform });

      const stored = await f.client.read(saved.id);
      assert.equal(JSON.stringify({ saved, content: stored.content }).includes(firstKey), false);

      const method = await f.method(scenario.methodId);
      assert.equal(connectionConsole(method, saved.data.connection.fields), scenario.consoleUrl);

      const initialExpected = scenario.outputs(firstKey);
      const initialDelivered = await f.inputs(Object.keys(initialExpected).map(name => ({ name, source: { id: saved.id, output: name } })));
      assert.deepEqual(initialDelivered.environment, initialExpected);

      const updatedKey = `updated-${scenario.platform}-secret-key`;
      const updated = await f.saveConnection({ methodId: scenario.methodId, connectionId: saved.id,
        fields: { platform: scenario.platform, token: updatedKey } });
      assert.equal(updated.id, saved.id);
      assert.ok(holdsConnection(updated));
      if (!holdsConnection(updated)) return;
      assert.deepEqual(updated.data.connection.fields, { platform: scenario.platform });

      const updatedStored = await f.client.read(updated.id);
      assert.equal(JSON.stringify({ updated, content: updatedStored.content }).includes(updatedKey), false);

      const updatedExpected = scenario.outputs(updatedKey);
      const updatedDelivered = await f.inputs(Object.keys(updatedExpected).map(name => ({ name, source: { id: updated.id, output: name } })));
      assert.deepEqual(updatedDelivered.environment, updatedExpected);
    });
  }
});

test('Zhipuで未対応のプラットフォームを指定した場合は受け付けない', async t => {
  const f = await flowFixture();
  t.after(f.close);
  for (const methodId of ['zhipu:api_key', 'zhipu:coding_plan'] as const) {
    await assert.rejects(f.saveConnection({ methodId, fields: { platform: 'other', token: 'private-test-key' } }));
  }
});
