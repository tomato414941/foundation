import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import pg from 'pg';
import { configuration } from '../server/config.js';
import { Database } from '../server/database.js';
import { Vault } from '../server/vault.js';
import { Authorization } from '../server/authorization.js';
import { Audit } from '../server/audit.js';
import { Principals } from '../server/principals.js';
import { Relations } from '../server/relations.js';
import { Authentication } from '../server/authentication.js';
import { Resources } from '../server/resources.js';
import type { Mailer } from '../server/mail.js';
import { encode, newIdentityKeys, publicPart } from '../shared/encryption.js';
import type { IdentityKeysValue } from '../shared/encryption.js';
import { openValue, sealValues } from '../shared/custody.js';
import type { SealedItemValue } from '../shared/custody.js';
import type { JsonValue, PublicEncryptionKey } from '../shared/contracts.js';
import type { JWK } from 'jose';
import type { Actor } from '../server/authorization.js';
import { KeyResets } from '../server/key-resets.js';
import { Custody } from '../server/custody.js';
import { KeySharing } from '../server/key-sharing.js';
import { Contents } from '../server/contents.js';
import { MemoryBucket } from './fakes.js';

function testDatabaseUrl() {
  const value = process.env.TEST_DATABASE_URL;
  if (!value) throw new Error('Run npm test or npm run test:ui, or set TEST_DATABASE_URL.');
  return value;
}
export const databaseUrl = testDatabaseUrl();
export class TestMailer implements Mailer {
  readonly enabled = true;
  readonly sent: Array<{ address: string; link: string; locale: 'ja' | 'en' }> = [];
  async send(address: string, link: string, locale: 'ja' | 'en') {
    this.sent.push({ address, link, locale });
  }
}
// Registers an identity with its key, as the CLI does.
export async function enroll(authentication: Authentication, name: string, keys?: IdentityKeysValue) {
  const identityKeys = keys ?? await newIdentityKeys();
  return { ...await authentication.enroll(name, publicPart(identityKeys.encryption)), keys: identityKeys };
}
// What anyone who sees an item with one hidden value reads of it.
export const itemMetadata = (value: string) => ({ kind: 'values' as const, values: [{ name: 'value', hidden: true, bytes: encode(value).byteLength }] });
// The sealed content of such an item, as a device seals it, and its value opened again.
export const sealItemValue = (value: string, recipients: Array<{ publicKey: PublicEncryptionKey }>, revision = 1) =>
  sealValues([{ name: 'value', bytes: encode(value) }], recipients, revision, itemMetadata(value));
export const openItemValue = (content: SealedItemValue, keys: { privateKey: JWK | CryptoKey; publicKey: PublicEncryptionKey }) =>
  openValue(content, 'value', keys.privateKey, keys.publicKey);
// The sealed content of an item that holds a connection or is an application: what the service gave is its one hidden
// value, named as the part kept beside it is.
export const sealPart = (part: 'connection' | 'application', value: string, recipients: Array<{ publicKey: PublicEncryptionKey }>,
  revision: number, metadata: Record<string, JsonValue>) =>
  sealValues([{ name: part, bytes: encode(value) }], recipients, revision,
    { kind: part, values: [{ name: part, hidden: true, bytes: encode(value).byteLength }], [part]: metadata });
export async function fixture(overrides: Record<string, string> = {}) {
  const schema = 'test_' + randomUUID().replaceAll('-', '');
  const admin = new pg.Pool({ connectionString: databaseUrl });
  await admin.query(`CREATE SCHEMA "${schema}"`);
  const dataDirectory = await mkdtemp(join(tmpdir(), 'foundation-test-'));
  const config = await configuration({
    DATABASE_URL: databaseUrl,
    FOUNDATION_KEY: randomBytes(32).toString('base64url'),
    FOUNDATION_DATA: dataDirectory,
    FOUNDATION_ORIGIN: 'https://foundation.test',
    FOUNDATION_LOG_LEVEL: 'silent',
    ...overrides,
  });
  const db = new Database(databaseUrl, { schema }), bucket = new MemoryBucket();
  await db.migrate(config, bucket);
  const vault = await Vault.initialize(db, config);
  const authorization = new Authorization(db),
    audit = new Audit(db),
    principals = new Principals(db, authorization, audit),
    resources = new Resources(db, authorization, audit, principals),
    mailer = new TestMailer(),
    relations = new Relations(db, authorization, audit, principals, resources);
  const authentication = new Authentication(db, principals, authorization, audit, mailer, config),
    keyResets = new KeyResets(db, authorization, audit, config);
  const contents = new Contents(resources, bucket, config), custody = new Custody(resources, relations, contents);
  principals.keySharing = new KeySharing(custody);
  async function person(name = 'Owner') {
    const identityKeys = await newIdentityKeys();
    const keys = { ...identityKeys, publicKey: publicPart(identityKeys.encryption), privateKey: identityKeys.encryption };
    const enrollment = await enroll(authentication, name, identityKeys);
    const actor = (await authentication.authenticate(enrollment.token))!;
    return { ...enrollment, actor, keys };
  }
  // Seals a value for whoever may open a new item of the owner's, as a device does, and saves it: as an item with that
  // one hidden value, or as the tokens of a connection or the credentials of an application, with what is kept beside.
  async function keep(actor: Actor, ownerId: string, name: string, value: string,
    part: 'value' | 'connection' | 'application' = 'value', metadata?: Record<string, JsonValue>) {
    const id = randomUUID(), recipients = await custody.ownerRecipients(ownerId);
    const content = part === 'value' ? await sealItemValue(value, recipients)
      : await sealPart(part, value, recipients, 1, metadata ?? {});
    return custody.put(actor, { id, name, ownerId, content });
  }
  async function close() {
    await db.close();
    await admin.query(`DROP SCHEMA "${schema}" CASCADE`);
    await admin.end();
    await rm(dataDirectory, { recursive: true, force: true });
  }
  return {
    config,
    db,
    bucket,
    vault,
    contents,
    custody,
    authorization,
    audit,
    principals,
    relations,
    authentication,
    keyResets,
    resources,
    mailer,
    person,
    keep,
    close,
  };
}
