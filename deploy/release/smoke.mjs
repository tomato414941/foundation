import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import { configuration } from '../../dist/server/config.js';
import { createContext } from '../../dist/server/context.js';
import { Client } from '../../dist/cli/src/client.js';
import { saveIdentity } from '../../dist/cli/src/config.js';
import { CustodyClient } from '../../dist/shared/client.js';
import { contentLimit } from '../../dist/shared/custody.js';
import { encode, newIdentityKeys, publicPart } from '../../dist/shared/encryption.js';
import { cleanupIdentities } from './cleanup.mjs';

// Only disposable identities and test material are used, including against production.
const config = await configuration();
const context = await createContext(config);
const directory = await mkdtemp(join(tmpdir(), 'foundation-release-smoke-'));
const identities = [], resources = [];
let finished = false, storageVerified = false;
const check = async path => {
  const response = await fetch(config.origin + path, { signal: AbortSignal.timeout(30_000), redirect: 'error' });
  assert.equal(response.status, 200, 'Public request failed: ' + path);
  return response;
};
try {
  assert.equal((await (await check('/health')).json()).ok, true);
  const html = await (await check('/signin')).text();
  assert.ok(html.includes('/assets/'), 'The sign-in page must load its built assets.');
  const asset = html.match(/(?:src|href)="(\/assets\/[^"<>]+\.(?:js|css))"/);
  assert.ok(asset); await check(asset[1]);
  for (let index = 0; index < 2; index++) {
    const keys = await newIdentityKeys(), publicKey = publicPart(keys.encryption);
    const enrollment = await context.authentication.enroll('Release verification ' + crypto.randomUUID(), publicKey);
    identities.push(enrollment.principal.id);
    const client = new Client({ origin: config.origin, principalId: enrollment.principal.id, token: enrollment.token, keys });
    const custody = new CustodyClient(client, config.origin, enrollment.principal.id, { publicKey, privateKey: keys.encryption });
    identities[index] = { id: enrollment.principal.id, client, custody };
  }
  const [owner, caller] = identities;
  // The CLI of this release opens a value on this machine and hands it to a local command, which sees it masked
  // nowhere but in its own environment.
  const secret = 'release-input-' + crypto.randomUUID();
  const input = await owner.custody.saveItem({ id: crypto.randomUUID(), ownerId: owner.id }, 'Release input',
    [{ name: 'value', hidden: true, bytes: encode(secret) }]);
  resources.push(input.id);
  const home = join(directory, 'cli');
  process.env.XDG_CONFIG_HOME = home;
  await saveIdentity(owner.client.identity);
  const command = spawn(process.execPath, ['/app/release/cli.mjs', 'exec', '--inputs', JSON.stringify([{ name: 'TOKEN', source: { id: input.id } }]),
    '--', process.execPath, '-e', 'process.stdout.write(process.env.TOKEN === process.argv[1] ? "opened" : "unopened")', secret],
    { env: { ...process.env, XDG_CONFIG_HOME: home }, stdio: ['ignore', 'pipe', 'pipe'] });
  let printed = '';
  command.stdout.on('data', chunk => { printed += chunk; });
  assert.equal(await new Promise(resolve => command.once('close', resolve)), 0);
  assert.equal(printed, 'opened');
  await assert.rejects(caller.custody.read(input.id));
  // A value larger than an item carries is kept apart from it, encrypted in the bucket; its owner reads it back as it
  // was, and the bucket gives it up once the item is gone.
  if (context.contents.store.enabled) {
    const large = new Uint8Array(contentLimit + 1).map((_, index) => index % 251);
    const file = await owner.custody.saveItem({ id: crypto.randomUUID(), ownerId: owner.id }, 'Release file',
      [{ name: 'value', hidden: true, bytes: large }]);
    resources.push(file.id);
    const { content } = await owner.custody.read(file.id);
    assert.ok('content' in content.values[0].sealed);
    assert.deepEqual(await owner.custody.value(content, 'value'), large);
    await assert.rejects(caller.custody.api.bytes('/api/contents/' + content.values[0].sealed.content.id + '/segments/0'));
    storageVerified = true;
  }
  finished = true;
} finally {
  const failures = [];
  for (const id of resources.reverse()) {
    try {
      const row = await context.resources.get(id);
      await context.resources.delete({ id: row.owner_id }, row);
    }
    catch (error) { failures.push(error); }
  }
  await context.contents.collect().catch(error => failures.push(error));
  if (!failures.length) {
    const ids = identities.map(value => typeof value === 'string' ? value : value.id);
    await cleanupIdentities(context.db, ids);
  }
  await context.db.close(); await rm(directory, { recursive: true, force: true });
  if (failures.length) throw new AggregateError(failures, 'Release verification cleanup failed.');
}
assert.equal(finished, true);
console.log(JSON.stringify({ verified: true, publicUrl: true, database: true, storage: storageVerified, exec: true, cleanup: true }));
