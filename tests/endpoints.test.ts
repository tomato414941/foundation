import test from 'node:test';
import assert from 'node:assert/strict';
import { fixture } from './support.js';
import { createContext } from '../server/context.js';
import { buildApp } from '../server/app.js';

test('APIは受け口の一覧を、それぞれが何をするかの説明つきで返し、存在しない受け口を呼んだ相手にその一覧を案内する', async t => {
  const f = await fixture(),
    app = await buildApp(await createContext(f.config, { db: f.db, mailer: f.mailer }));
  t.after(async () => {
    await app.close();
    await f.close();
  });
  const listed = await app.inject('/api/endpoints');
  assert.equal(listed.statusCode, 200, listed.body);
  assert.match(String(listed.headers['content-type']), /^text\/plain/);
  const lines = listed.body.trim().split('\n').slice(2);
  assert.ok(lines.length > 50, listed.body);
  for (const line of lines) assert.match(line, /^(GET|POST|PUT|PATCH|DELETE) \/api\/\S+ {2,}\S.+$/);
  assert.ok(lines.some(line => /^GET \/api\/principals\/:id\/resources +List the resources a principal holds/.test(line)), listed.body);
  // Each of them answers: none of the listed paths is one the server does not have.
  for (const line of lines.filter(line => line.startsWith('GET '))) {
    const path = line.split(/\s+/)[1]!.replaceAll(/:[A-Za-z]+/g, '00000000-0000-4000-8000-000000000000');
    assert.ok(!(await app.inject(path)).body.includes('This endpoint does not exist.'), path);
  }
  const guessed = await app.inject('/api/connections');
  assert.equal(guessed.statusCode, 404);
  assert.deepEqual(guessed.json(), { error: { code: 'not_found',
    message: 'This endpoint does not exist. GET /api/endpoints lists those that do.' } });
});
