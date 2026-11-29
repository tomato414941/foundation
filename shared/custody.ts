import { z } from 'zod';
import type { JWK } from 'jose';
import { JsonObject, Sealed, Time, ValueName, distinctNames } from './contracts.js';
import type { JsonValue, PublicEncryptionKey, SealedContent } from './contracts.js';
import { base64, open, seal, thumbprint } from './encryption.js';
import type { DeviceKeys } from './client.js';

export const contentLimit = 1_000_000;
// What a key protects, as Foundation keeps it: an item's hidden values, each sealed under its name for everyone who may
// open the item, by the public key each has, so that using one opens only that one; with what anyone who sees the item
// reads of it. Each save is the next revision.
const kept = { revision: z.number().int().positive(), updatedAt: Time, metadata: JsonObject };
const SealedValues = z.array(z.object({ name: ValueName, sealed: Sealed }).strict()).max(32)
  .refine(distinctNames, 'Seal each hidden value of an item once.');
export const SealedItem = z.object({ ...kept, values: SealedValues }).strict();
export type SealedItemValue = z.infer<typeof SealedItem>;
// A sealed item as a device reads it: fields Foundation adds later are left out, so that adding one stops no device.
export const SealedItemRead = z.object({ ...kept, values: SealedValues });
// The size of what a part seals, which is the size of its ciphertext.
export const sealedBytes = (sealed: SealedContent) => Math.floor(sealed.ciphertext.length * 3 / 4);

const sealFor = async (bytes: Uint8Array, recipients: Array<{ publicKey: PublicEncryptionKey }>) =>
  seal(bytes, await Promise.all(recipients.map(async recipient => ({
    id: await thumbprint(recipient.publicKey), publicKey: recipient.publicKey }))));
// Seals each hidden value of an item on its own, for the same recipients.
export async function sealValues(values: Array<{ name: string; bytes: Uint8Array }>,
  recipients: Array<{ publicKey: PublicEncryptionKey }>, revision: number, metadata: Record<string, JsonValue>): Promise<SealedItemValue> {
  if (values.reduce((total, value) => total + value.bytes.byteLength, 0) > contentLimit)
    throw new Error('The content exceeds its storage limit.');
  const sealed = [];
  for (const value of values) sealed.push({ name: value.name, sealed: await sealFor(value.bytes, recipients) });
  return SealedItem.parse({ revision, updatedAt: new Date().toISOString(), metadata, values: sealed });
}
// Whether every hidden value of the item is sealed for this public key.
export async function sealedFor(item: SealedItemValue, publicKey: PublicEncryptionKey) {
  const id = await thumbprint(publicKey);
  return item.values.every(value => value.sealed.recipients.some(recipient => recipient.header.kid === id));
}
// Opens one hidden value of an item.
export async function openValue(item: SealedItemValue, name: string, privateKey: JWK | CryptoKey, publicKey: PublicEncryptionKey) {
  const value = item.values.find(entry => entry.name === name);
  if (!value) throw new Error('This item has no hidden value of that name.');
  return open(value.sealed, privateKey, await thumbprint(publicKey));
}
// Seals the same content again for other recipients, as its next revision.
export async function resealItem(item: SealedItemValue, keys: DeviceKeys, recipients: Array<{ publicKey: PublicEncryptionKey }>,
  revision: number) {
  const values = [];
  for (const { name } of item.values) values.push({ name, bytes: await openValue(item, name, keys.privateKey, keys.publicKey) });
  return sealValues(values, recipients, revision, item.metadata);
}
// A line of a principal's export as the holder keeps it: an item's hidden values are opened and put in their place by
// name, so that the file holds what was kept without Foundation. What is not sealed for this device's key stays in the
// line as it was sealed, and its id is returned.
const ExportedItem = z.object({ resource: z.object({ id: z.string() }), custody: SealedItemRead });
export async function openExportLine(line: string, keys: DeviceKeys): Promise<{ line: string; sealed?: string }> {
  const entry = JSON.parse(line) as Record<string, unknown>;
  if (entry.type !== 'resource' || entry.custody === undefined) return { line };
  const { resource, custody } = ExportedItem.parse(entry);
  if (!(await sealedFor(custody, keys.publicKey))) return { line, sealed: resource.id };
  const { custody: _custody, ...opened } = entry;
  const values = [];
  for (const { name } of custody.values)
    values.push({ name, content: base64(await openValue(custody, name, keys.privateKey, keys.publicKey)) });
  return { line: JSON.stringify({ ...opened, values }) };
}
