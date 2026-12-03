import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { generalDecrypt, importJWK } from 'jose';
import { PublicKey, Sealed } from '../shared/contracts.js';
import { decode, decryptSegment, decryptWhole, encode, encryptSegment, hold, newContentKey, newEncryptionKey, open, seal, unbase64url, unwrap,
  unwrapKey, wrap, wrapKey } from '../shared/encryption.js';

const sample = JSON.parse(await readFile(new URL('./fixtures/encryption.json', import.meta.url), 'utf8'));
const publicKey = PublicKey.parse(sample.publicKey);
const context = 'resource:' + sample.resourceId;

test('保存済みの暗号鍵と内容を復号し、共有相手の鍵で開けるように暗号化する', async () => {
  const privateKey = await unwrap(sample.wrappedKey, unbase64url(sample.prf), sample.principalId);
  assert.deepEqual(privateKey, sample.privateKey);
  const content = await open(Sealed.parse(sample.sealed), await hold(privateKey), sample.principalId, context);
  assert.equal(decode(content), sample.plaintext);
  const next = await newEncryptionKey();
  const sealed = await seal(content, [
    { id: sample.principalId, publicKey },
    { id: sample.resourceId, publicKey: next.publicKey },
  ], context);
  for (const [id, key] of [[sample.principalId, privateKey], [sample.resourceId, next.privateKey]] as const) {
    assert.equal(decode(await open(sealed, key, id, context)), sample.plaintext);
    const jwe = { ...sealed, recipients: sealed.recipients.filter(recipient => recipient.header.kid === id) };
    assert.equal(decode((await generalDecrypt(jwe, await importJWK(key, 'ECDH-ES+A256KW'))).plaintext), sample.plaintext);
  }
  const nextPrf = crypto.getRandomValues(new Uint8Array(32));
  const wrapped = await wrap(privateKey, nextPrf, sample.principalId);
  assert.deepEqual(await unwrap(wrapped, nextPrf, sample.principalId), privateKey);
});

test('改変された暗号文と異なる鍵による復号を拒否する', async () => {
  await assert.rejects(unwrap(sample.wrappedKey, new Uint8Array(32), sample.principalId));
  await assert.rejects(unwrap(sample.wrappedKey, unbase64url(sample.prf), sample.resourceId));
  const sealed = Sealed.parse(sample.sealed);
  await assert.rejects(open(sealed, sample.privateKey, sample.principalId, 'resource:other'));
  const damaged = unbase64url(sealed.ciphertext);
  damaged[12] = damaged[12]! ^ 1;
  await assert.rejects(open({ ...sealed, ciphertext: Buffer.from(damaged).toString('base64url') }, sample.privateKey, sample.principalId, context));
  const stranger = await newEncryptionKey();
  await assert.rejects(open(sealed, stranger.privateKey, sample.principalId, context));
});

test('保存済みの内容の鍵だけを別の相手へ包み直し、暗号文はそのままに新しい相手が開ける', async () => {
  const privateKey = await unwrap(sample.wrappedKey, unbase64url(sample.prf), sample.principalId);
  const sealed = Sealed.parse(sample.sealed), next = await newEncryptionKey(), other = await newEncryptionKey();
  const key = await unwrapKey(sealed, await hold(privateKey), sample.principalId);
  const moved = { ...sealed, recipients: await wrapKey(key, [{ id: 'next', publicKey: next.publicKey }, { id: 'other', publicKey: other.publicKey }]) };
  for (const [id, own] of [['next', next.privateKey], ['other', other.privateKey]] as const)
    assert.equal(decode(await decryptWhole(await unwrapKey(moved, own, id), moved)), sample.plaintext);
  await assert.rejects(unwrapKey(moved, privateKey, sample.principalId));
  // Content first sealed for several recipients stays a JWE that any JWE implementation opens once its key is wrapped
  // again; content sealed for one alone names its ephemeral key in the protected header, and opens here the same.
  const shared = await seal(encode('for several'), [{ id: 'one', publicKey }, { id: 'two', publicKey: other.publicKey }]);
  const reshared = { ...shared, recipients: await wrapKey(await unwrapKey(shared, privateKey, 'one'), [{ id: 'next', publicKey: next.publicKey }]) };
  assert.equal(decode(await open(reshared, next.privateKey, 'next')), 'for several');
  const alone = await seal(encode('for one'), [{ id: 'one', publicKey }]);
  const again = { ...alone, recipients: await wrapKey(await unwrapKey(alone, privateKey, 'one'), [{ id: 'next', publicKey: next.publicKey }]) };
  assert.equal(decode(await decryptWhole(await unwrapKey(again, next.privateKey, 'next'), again)), 'for one');
});

test('区切って暗号化した内容は、元の位置と最後かどうかが合うときだけ開ける', async () => {
  const key = await newContentKey(), iv = crypto.getRandomValues(new Uint8Array(12));
  const first = await encryptSegment(key, iv, 0, false, encode('first')), last = await encryptSegment(key, iv, 1, true, encode('last'));
  assert.equal(decode(await decryptSegment(key, iv, 0, false, first)), 'first');
  assert.equal(decode(await decryptSegment(key, iv, 1, true, last)), 'last');
  await assert.rejects(decryptSegment(key, iv, 1, false, first));
  await assert.rejects(decryptSegment(key, iv, 0, true, first));
  await assert.rejects(decryptSegment(key, iv, 1, false, last));
  await assert.rejects(decryptSegment(await newContentKey(), iv, 0, false, first));
});
