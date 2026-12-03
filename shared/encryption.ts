import {
  CompactEncrypt,
  GeneralEncrypt,
  calculateJwkThumbprint,
  compactDecrypt,
  generalDecrypt,
  generateKeyPair,
  importJWK,
  exportJWK,
} from 'jose';
import type { JWK } from 'jose';
import { z } from 'zod';
import { PublicKey, Sealed, WrappedKey } from './contracts.js';
import type { PublicEncryptionKey, SealedContent, WrappedEncryptionKey } from './contracts.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const agreement = 'ECDH-ES+A256KW';
const encryption = 'A256GCM';
export const encode = (value: string) => encoder.encode(value);
export const decode = (value: Uint8Array) => decoder.decode(value);
export function base64(bytes: Uint8Array): string {
  let text = '';
  for (let offset = 0; offset < bytes.length; offset += 8192)
    text += String.fromCharCode(...bytes.subarray(offset, offset + 8192));
  return btoa(text);
}
export function base64url(bytes: Uint8Array): string {
  return base64(bytes).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}
export function unbase64url(text: string): Uint8Array {
  return Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/')), (character) =>
    character.charCodeAt(0),
  );
}
export async function newEncryptionKey(): Promise<{ publicKey: PublicEncryptionKey; privateKey: JWK }> {
  const pair = await generateKeyPair(agreement, { crv: 'P-256', extractable: true });
  return {
    publicKey: PublicKey.parse(await exportJWK(pair.publicKey)),
    privateKey: await exportJWK(pair.privateKey),
  };
}
export const PrivateKey = PublicKey.extend({ d: z.string().regex(/^[A-Za-z0-9_-]{43}$/) });
// The private key a principal opens what is sealed for it with, as its devices keep and wrap it.
export const IdentityKeys = z.object({ encryption: PrivateKey });
export type IdentityKeysValue = z.infer<typeof IdentityKeys>;
export async function newIdentityKeys(): Promise<IdentityKeysValue> {
  return IdentityKeys.parse({ encryption: (await newEncryptionKey()).privateKey });
}
export function publicPart(key: JWK | PublicEncryptionKey): PublicEncryptionKey {
  return PublicKey.parse({ kty: key.kty, crv: key.crv, x: key.x, y: key.y });
}
// What a sealed value names a public key by: its JWK thumbprint (RFC 7638).
export function thumbprint(key: JWK | PublicEncryptionKey): Promise<string> {
  return calculateJwkThumbprint(publicPart(key), 'sha256');
}
// Seals the bytes for each recipient's public key, under the id it is found by. A context, when given, binds the value
// to what it was sealed for: opening it names the same context.
export async function seal(
  bytes: Uint8Array,
  recipients: Array<{ id: string; publicKey: PublicEncryptionKey }>,
  context?: string,
): Promise<SealedContent> {
  if (!recipients.length || new Set(recipients.map((value) => value.id)).size !== recipients.length)
    throw new Error('Recipients must be distinct and nonempty.');
  const envelope = new GeneralEncrypt(bytes).setProtectedHeader({ enc: encryption });
  if (context !== undefined) envelope.setAdditionalAuthenticatedData(encode(context));
  for (const recipient of recipients)
    envelope
      .addRecipient(await importJWK(recipient.publicKey, agreement))
      .setUnprotectedHeader({ alg: agreement, kid: recipient.id });
  return Sealed.parse(await envelope.encrypt());
}
export async function open(
  sealed: SealedContent,
  privateKey: JWK | CryptoKey,
  id: string,
  context?: string,
): Promise<Uint8Array> {
  if (context !== undefined && sealed.aad !== base64url(encode(context)))
    throw new Error('The encrypted content belongs to a different item.');
  const recipient = sealed.recipients.find((value) => value.header.kid === id);
  if (!recipient) throw new Error('This principal cannot decrypt the content.');
  const key = privateKey instanceof CryptoKey ? privateKey : await importJWK(privateKey, agreement);
  const result = await generalDecrypt({ ...sealed, recipients: [recipient] }, key, {
    keyManagementAlgorithms: [agreement],
    contentEncryptionAlgorithms: [encryption],
  });
  return result.plaintext;
}
// What is sealed for several recipients is encrypted once, under a content key of its own, and that key is wrapped for
// each recipient as a JWE recipient is (RFC 7518 4.6, ECDH-ES+A256KW). Sealing it for others wraps the same key again,
// and what it encrypts stays as it is.
const keyAgreement = { name: 'ECDH', namedCurve: 'P-256' } as const;
const uint32 = (value: number) => {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value);
  return bytes;
};
const joined = (...parts: Uint8Array[]) => {
  const bytes = new Uint8Array(parts.reduce((total, part) => total + part.byteLength, 0));
  let offset = 0;
  for (const part of parts) { bytes.set(part, offset); offset += part.byteLength; }
  return bytes;
};
// The key that wraps a content key for one recipient: the Concat KDF over the secret it agrees with them, with neither
// party named, as ECDH-ES+A256KW derives it.
async function keyWrappingKey(secret: ArrayBuffer): Promise<CryptoKey> {
  const algorithm = encode(agreement);
  const derived = await crypto.subtle.digest('SHA-256',
    joined(uint32(1), new Uint8Array(secret), uint32(algorithm.byteLength), algorithm, uint32(0), uint32(0), uint32(256)));
  return crypto.subtle.importKey('raw', derived, 'AES-KW', false, ['wrapKey', 'unwrapKey']);
}
const agreed = async (publicKey: PublicEncryptionKey, privateKey: CryptoKey) => crypto.subtle.deriveBits(
  { name: 'ECDH', public: await crypto.subtle.importKey('jwk', publicPart(publicKey), keyAgreement, false, []) }, privateKey, 256);
type Recipients = SealedContent['recipients'];
export function newContentKey(): Promise<CryptoKey> {
  return crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}
// The content key wrapped for each recipient's public key, under the id it is found by.
export async function wrapKey(contentKey: CryptoKey, recipients: Array<{ id: string; publicKey: PublicEncryptionKey }>):
  Promise<Recipients> {
  if (!recipients.length || new Set(recipients.map((value) => value.id)).size !== recipients.length)
    throw new Error('Recipients must be distinct and nonempty.');
  const wrapped = [];
  for (const recipient of recipients) {
    const ephemeral = await crypto.subtle.generateKey(keyAgreement, true, ['deriveBits']);
    const kek = await keyWrappingKey(await agreed(recipient.publicKey, ephemeral.privateKey));
    wrapped.push({
      encrypted_key: base64url(new Uint8Array(await crypto.subtle.wrapKey('raw', contentKey, kek, 'AES-KW'))),
      header: { alg: agreement, kid: recipient.id, epk: publicPart(await crypto.subtle.exportKey('jwk', ephemeral.publicKey) as JWK) },
    });
  }
  return wrapped;
}
// The content key, as the recipient with this id unwraps it. Content sealed for one recipient alone may name the
// ephemeral key in its protected header, which wrapping the key again for others leaves as it is.
export async function unwrapKey(sealed: { protected?: string; recipients: Recipients }, privateKey: JWK | CryptoKey, id: string):
  Promise<CryptoKey> {
  const recipient = sealed.recipients.find((value) => value.header.kid === id);
  if (!recipient) throw new Error('This principal cannot decrypt the content.');
  const shared = sealed.protected === undefined ? {} : z.record(z.string(), z.unknown())
    .parse(JSON.parse(decode(unbase64url(sealed.protected))));
  const { alg, apu, apv } = { ...shared, ...recipient.header }, epk = recipient.header.epk ?? PublicKey.parse(shared.epk);
  if (alg !== agreement || apu !== undefined || apv !== undefined) throw new Error('The content key is wrapped another way.');
  const own = privateKey instanceof CryptoKey ? privateKey
    : await crypto.subtle.importKey('jwk', { ...publicPart(privateKey), d: privateKey.d }, keyAgreement, false, ['deriveBits']);
  return crypto.subtle.unwrapKey('raw', new Uint8Array(unbase64url(recipient.encrypted_key)), await keyWrappingKey(await agreed(epk, own)),
    'AES-KW', 'AES-GCM', true, ['encrypt', 'decrypt']);
}
// Content small enough to keep in one piece, encrypted under the content key as the content of a JWE is (A256GCM), for
// its key to be wrapped beside it.
const wholeHeader = base64url(encode(JSON.stringify({ enc: encryption })));
export async function encryptWhole(contentKey: CryptoKey, bytes: Uint8Array) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: encode(wholeHeader) }, contentKey,
    new Uint8Array(bytes)));
  return { protected: wholeHeader, iv: base64url(iv), ciphertext: base64url(sealed.subarray(0, -16)), tag: base64url(sealed.subarray(-16)) };
}
export async function decryptWhole(contentKey: CryptoKey, sealed: Pick<SealedContent, 'protected' | 'iv' | 'ciphertext' | 'tag' | 'aad'>) {
  if (z.object({ enc: z.literal(encryption) }).passthrough().safeParse(JSON.parse(decode(unbase64url(sealed.protected)))).error)
    throw new Error('The content is encrypted another way.');
  const additional = sealed.aad === undefined ? sealed.protected : sealed.protected + '.' + sealed.aad;
  try {
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(unbase64url(sealed.iv)), additionalData: encode(additional) },
      contentKey, joined(unbase64url(sealed.ciphertext), unbase64url(sealed.tag))));
  } catch {
    throw new Error('The content does not open with its key.');
  }
}
// Content too large to keep in one piece is encrypted in segments of this size, each under the content key with a nonce
// of its own: the base nonce with the segment's place and whether it is the last folded into its last five bytes, so
// that a segment opens only in its place and content cut short does not open (the STREAM construction).
export const segmentBytes = 4 * 1024 * 1024;
export const segmentOverhead = 16;
function segmentNonce(iv: Uint8Array, index: number, last: boolean) {
  if (iv.byteLength !== 12 || !Number.isInteger(index) || index < 0 || index > 0xffffffff) throw new Error('Choose a segment.');
  const nonce = iv.slice(), view = new DataView(nonce.buffer);
  view.setUint32(7, view.getUint32(7) ^ index);
  nonce[11] = nonce[11]! ^ (last ? 1 : 0);
  return nonce;
}
export async function encryptSegment(contentKey: CryptoKey, iv: Uint8Array, index: number, last: boolean, plaintext: Uint8Array) {
  return new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: segmentNonce(iv, index, last) }, contentKey,
    new Uint8Array(plaintext)));
}
export async function decryptSegment(contentKey: CryptoKey, iv: Uint8Array, index: number, last: boolean, ciphertext: Uint8Array) {
  try {
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: segmentNonce(iv, index, last) }, contentKey,
      new Uint8Array(ciphertext)));
  } catch {
    throw new Error('A segment of the content does not open in its place.');
  }
}
export async function hold(privateKey: JWK): Promise<CryptoKey> {
  const key = await importJWK(privateKey, agreement, { extractable: false });
  if (!(key instanceof CryptoKey)) throw new Error('An asymmetric private key is required.');
  return key;
}
async function wrappingKey(prf: Uint8Array): Promise<Uint8Array> {
  const base = await crypto.subtle.importKey('raw', new Uint8Array(prf), 'HKDF', false, ['deriveBits']);
  return new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt: encode('Foundation'), info: encode('passkey encryption key') },
      base,
      256,
    ),
  );
}
export async function wrap(privateKey: unknown, prf: Uint8Array, principalId: string): Promise<WrappedEncryptionKey> {
  return WrappedKey.parse(await new CompactEncrypt(encode(JSON.stringify(privateKey)))
    .setProtectedHeader({ alg: 'dir', enc: encryption, sub: principalId })
    .encrypt(await wrappingKey(prf)));
}
export async function unwrap<T = JWK>(value: string, prf: Uint8Array, principalId: string): Promise<T> {
  const result = await compactDecrypt(value, await wrappingKey(prf), {
    keyManagementAlgorithms: ['dir'],
    contentEncryptionAlgorithms: [encryption],
  });
  if (result.protectedHeader.sub !== principalId)
    throw new Error('The key belongs to a different principal.');
  return JSON.parse(decode(result.plaintext)) as T;
}
