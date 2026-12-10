import test from 'node:test';
import assert from 'node:assert/strict';
import { holdsConnection } from '../shared/contracts.js';
import { flowFixture } from './flow-support.js';

test('npmのアクセストークンを暗号化して保存し、更新したトークンをNPM_TOKENとNODE_AUTH_TOKENとして手元のコマンドへ渡す', async t => {
  const f = await flowFixture();
  t.after(f.close);
  const firstToken = 'npm_first-private-test-token';
  const first = await f.saveConnection({ methodId: 'npm:token', fields: { token: firstToken } });
  assert.ok(holdsConnection(first));
  if (!holdsConnection(first)) return;
  assert.deepEqual(first.data.connection.services, [{ id: 'npm', name: 'npm' }]);
  const firstStored = await f.client.read(first.id);
  assert.equal(JSON.stringify({ first, content: firstStored.content }).includes(firstToken), false);
  const initialDelivered = await f.inputs(['NPM_TOKEN', 'NODE_AUTH_TOKEN'].map(name => ({ name, source: { id: first.id, output: name } })));
  assert.deepEqual(initialDelivered.environment, { NPM_TOKEN: firstToken, NODE_AUTH_TOKEN: firstToken });

  const updatedToken = 'npm_updated-private-test-token';
  const updated = await f.saveConnection({ methodId: 'npm:token', connectionId: first.id, fields: { token: updatedToken } });
  assert.equal(updated.id, first.id);
  const updatedStored = await f.client.read(updated.id);
  assert.equal(JSON.stringify({ updated, content: updatedStored.content }).includes(updatedToken), false);
  const updatedDelivered = await f.inputs(['NPM_TOKEN', 'NODE_AUTH_TOKEN'].map(name => ({ name, source: { id: updated.id, output: name } })));
  assert.deepEqual(updatedDelivered.environment, { NPM_TOKEN: updatedToken, NODE_AUTH_TOKEN: updatedToken });
});

test('npmのアクセストークンに空白が含まれる場合は受け付けない', async t => {
  const f = await flowFixture();
  t.after(f.close);
  for (const token of ['npm_has space', ' npm_leading', 'npm_trailing\n']) {
    await assert.rejects(f.saveConnection({ methodId: 'npm:token', fields: { token } }));
  }
});
