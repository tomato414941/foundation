import { z } from 'zod';
import type { JWK } from 'jose';
import { Id, JsonObject, Sealed, SealedRecipients, Time, ValueName, distinctNames } from './contracts.js';
import type { JsonValue, PublicEncryptionKey, SealedContent } from './contracts.js';
import { base64, decryptSegment, decryptWhole, encryptWhole, newContentKey, segmentBytes, thumbprint, unbase64url, unwrapKey,
  wrapKey } from './encryption.js';
import type { DeviceKeys } from './client.js';

// What an item carries in itself, at most. A hidden value beyond it is kept apart from the item, in segments.
export const contentLimit = 1_000_000;
// A hidden value kept apart from its item: its content key wrapped for each who may open it, the base nonce of its
// segments, and the content Foundation keeps of it under its id, in this many segments.
export const SealedApart = z.object({ iv: z.string().regex(/^[A-Za-z0-9_-]{16}$/), recipients: SealedRecipients,
  content: z.object({ id: Id, segments: z.number().int().positive().max(1_000_000) }).strict() }).strict();
export type SealedApartValue = z.infer<typeof SealedApart>;
// What a key protects, as Foundation keeps it: an item's hidden values, each encrypted under a content key of its own,
// with that key wrapped under the value's name for everyone who may open the item, by the public key each has, so that
// using one opens only that one; with what anyone who sees the item reads of it. Each save is the next revision.
const kept = { revision: z.number().int().positive(), updatedAt: Time, metadata: JsonObject };
const SealedValue = z.object({ name: ValueName, sealed: z.union([Sealed, SealedApart]) }).strict();
export type SealedValueEntry = z.infer<typeof SealedValue>;
const SealedValues = z.array(SealedValue).max(32)
  .refine(distinctNames, 'Seal each hidden value of an item once.')
  .refine(values => {
    const ids = values.flatMap(value => 'content' in value.sealed ? [value.sealed.content.id] : []);
    return new Set(ids).size === ids.length;
  }, 'Keep each content apart for one value.');
export const SealedItem = z.object({ ...kept, values: SealedValues }).strict();
export type SealedItemValue = z.infer<typeof SealedItem>;
// A sealed item as a device reads it: fields Foundation adds later are left out, so that adding one stops no device.
export const SealedItemRead = z.object({ ...kept, values: SealedValues });
// The size of what a value carried in its item seals, which is the size of its ciphertext.
export const sealedBytes = (sealed: SealedContent) => Math.floor(sealed.ciphertext.length * 3 / 4);
// The segments content of this size is kept in: at least one, so that empty content is kept too.
export const segmentsFor = (bytes: number) => Math.max(1, Math.ceil(bytes / segmentBytes));
// What the item carries in itself of its hidden values.
export const carriedBytes = (values: SealedValueEntry[]) =>
  values.reduce((total, value) => total + ('content' in value.sealed ? 0 : sealedBytes(value.sealed)), 0);

// A hidden value to seal: content given now, which the item carries, or content encrypted already under a content key
// this device holds, whose key is wrapped for the recipients.
export type ValueSealing = { name: string; bytes: Uint8Array }
  | { name: string; key: CryptoKey; sealed: Omit<SealedContent, 'recipients'> | Omit<SealedApartValue, 'recipients'> };
// Seals each hidden value of an item on its own, for the same recipients.
export async function sealValues(values: ValueSealing[], recipients: Array<{ publicKey: PublicEncryptionKey }>, revision: number,
  metadata: Record<string, JsonValue>): Promise<SealedItemValue> {
  const carried = values.reduce((total, value) =>
    total + ('bytes' in value ? value.bytes.byteLength : 'ciphertext' in value.sealed ? sealedBytes({ ...value.sealed, recipients: [] }) : 0), 0);
  if (carried > contentLimit) throw new Error('The content exceeds its storage limit.');
  const keyed = await Promise.all(recipients.map(async recipient => ({ id: await thumbprint(recipient.publicKey), publicKey: recipient.publicKey })));
  const sealed = [];
  for (const value of values) {
    if ('bytes' in value) {
      const key = await newContentKey();
      sealed.push({ name: value.name, sealed: { ...await encryptWhole(key, value.bytes), recipients: await wrapKey(key, keyed) } });
    } else sealed.push({ name: value.name, sealed: { ...value.sealed, recipients: await wrapKey(value.key, keyed) } });
  }
  return SealedItem.parse({ revision, updatedAt: new Date().toISOString(), metadata, values: sealed });
}
// Whether every hidden value of the item is sealed for this public key.
export async function sealedFor(item: SealedItemValue, publicKey: PublicEncryptionKey) {
  const id = await thumbprint(publicKey);
  return item.values.every(value => value.sealed.recipients.some(recipient => recipient.header.kid === id));
}
function valueOf(item: SealedItemValue, name: string) {
  const value = item.values.find(entry => entry.name === name);
  if (!value) throw new Error('This item has no hidden value of that name.');
  return value;
}
// A hidden value of an item as this device seals it again: its content key, unwrapped here, and its content as it is.
export async function keptValue(item: SealedItemValue, name: string, keys: DeviceKeys) {
  const value = valueOf(item, name).sealed, { recipients: _recipients, ...sealed } = value;
  return { key: await unwrapKey(value, keys.privateKey, await thumbprint(keys.publicKey)), sealed };
}
// Where the segments of values kept apart are read from.
export interface SegmentReader { segment(id: string, index: number): Promise<Uint8Array> }
// Opens one hidden value of an item a piece at a time: one the item carries at once, one kept apart a segment at a time.
export async function* openPieces(item: SealedItemValue, name: string, privateKey: JWK | CryptoKey, publicKey: PublicEncryptionKey,
  reader?: SegmentReader): AsyncGenerator<Uint8Array> {
  const { sealed } = valueOf(item, name), key = await unwrapKey(sealed, privateKey, await thumbprint(publicKey));
  if (!('content' in sealed)) {
    yield await decryptWhole(key, sealed);
    return;
  }
  if (!reader) throw new Error('This value is kept apart from its item. Read its segments from Foundation.');
  const iv = unbase64url(sealed.iv), { id, segments } = sealed.content;
  for (let index = 0; index < segments; index++)
    yield await decryptSegment(key, iv, index, index === segments - 1, await reader.segment(id, index));
}
// Opens one hidden value of an item whole.
export async function openValue(item: SealedItemValue, name: string, privateKey: JWK | CryptoKey, publicKey: PublicEncryptionKey,
  reader?: SegmentReader) {
  const pieces: Uint8Array[] = [];
  for await (const piece of openPieces(item, name, privateKey, publicKey, reader)) pieces.push(piece);
  if (pieces.length === 1) return pieces[0]!;
  const bytes = new Uint8Array(pieces.reduce((total, piece) => total + piece.byteLength, 0));
  let offset = 0;
  for (const piece of pieces) { bytes.set(piece, offset); offset += piece.byteLength; }
  return bytes;
}
// Seals the same content again for other recipients, as its next revision: each value's content key is wrapped for
// them, and what it encrypts stays as it is.
export async function resealItem(item: SealedItemValue, keys: DeviceKeys, recipients: Array<{ publicKey: PublicEncryptionKey }>,
  revision: number) {
  const values: ValueSealing[] = [];
  for (const { name } of item.values) values.push({ name, ...await keptValue(item, name, keys) });
  return sealValues(values, recipients, revision, item.metadata);
}
// Base64 of bytes given a piece at a time, as text given a piece at a time.
async function* base64Pieces(pieces: AsyncIterable<Uint8Array>) {
  let rest = new Uint8Array(0);
  for await (const piece of pieces) {
    const bytes = new Uint8Array(rest.byteLength + piece.byteLength);
    bytes.set(rest);
    bytes.set(piece, rest.byteLength);
    const whole = bytes.byteLength - bytes.byteLength % 3;
    if (whole) yield base64(bytes.subarray(0, whole));
    rest = bytes.slice(whole);
  }
  if (rest.byteLength) yield base64(rest);
}
// A line of a principal's export as the holder keeps it: an item's hidden values are opened and put in their place by
// name, so that the file holds what was kept without Foundation. What is not sealed for this device's key stays in the
// line as it was sealed, and its id is returned. The line is given a piece at a time, for a value kept apart may be
// larger than fits in one string.
const ExportedItem = z.object({ resource: z.object({ id: z.string() }), custody: SealedItemRead });
export async function openExportLine(line: string, keys: DeviceKeys, reader: SegmentReader):
  Promise<{ pieces: AsyncIterable<string>; sealed?: string }> {
  const one = async function* (text: string) { yield text; };
  const entry = JSON.parse(line) as Record<string, unknown>;
  if (entry.type !== 'resource' || entry.custody === undefined) return { pieces: one(line) };
  const { resource, custody } = ExportedItem.parse(entry);
  if (!(await sealedFor(custody, keys.publicKey))) return { pieces: one(line), sealed: resource.id };
  const { custody: _custody, ...opened } = entry;
  return { pieces: (async function* () {
    yield JSON.stringify(opened).slice(0, -1) + ',"values":[';
    for (const [index, { name }] of custody.values.entries()) {
      yield (index ? ',' : '') + '{"name":' + JSON.stringify(name) + ',"content":"';
      yield* base64Pieces(openPieces(custody, name, keys.privateKey, keys.publicKey, reader));
      yield '"}';
    }
    yield ']}';
  })() };
}
