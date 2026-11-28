import { z } from 'zod';
import type { JWK } from 'jose';
import { JsonObject, Sealed, Time, ValueName, distinctNames } from './contracts.js';
import type { JsonValue, PublicEncryptionKey, SealedContent } from './contracts.js';
import { base64, open, seal, thumbprint } from './encryption.js';
import type { ProtectedKindName } from './protected.js';
import type { DeviceKeys } from './client.js';

export const contentLimit = 1_000_000;
// What a key protects, as Foundation keeps it: sealed for everyone who may open it, each by the public key it has, with
// what anyone who sees it reads of it. Each save is the next revision. An item's hidden values are sealed one by one,
// under their names, so that using one opens only that one. A connection or an application is sealed as one document.
const kept = { revision: z.number().int().positive(), updatedAt: Time, metadata: JsonObject };
const SealedValues = z.array(z.object({ name: ValueName, sealed: Sealed }).strict()).max(32)
  .refine(distinctNames, 'Seal each hidden value of an item once.');
export const SealedItem = z.union([
  z.object({ ...kept, sealed: Sealed }).strict(),
  z.object({ ...kept, values: SealedValues }).strict(),
]);
export type SealedItemValue = z.infer<typeof SealedItem>;
// A sealed item as a device reads it: fields Foundation adds later are left out, so that adding one stops no device.
export const SealedItemRead = z.union([z.object({ ...kept, sealed: Sealed }), z.object({ ...kept, values: SealedValues })]);
// A token set is renewed by whoever may open it: renewing changes no one who can open it.
export const renewable = (kind: ProtectedKindName) => kind === 'connection';
// Every sealed part of an item: its one document, or each of its hidden values.
export const sealedParts = (item: SealedItemValue): SealedContent[] =>
  'sealed' in item ? [item.sealed] : item.values.map(value => value.sealed);
// The size of what a part seals, which is the size of its ciphertext.
export const sealedBytes = (sealed: SealedContent) => Math.floor(sealed.ciphertext.length * 3 / 4);

const sealFor = async (bytes: Uint8Array, recipients: Array<{ publicKey: PublicEncryptionKey }>) =>
  seal(bytes, await Promise.all(recipients.map(async recipient => ({
    id: await thumbprint(recipient.publicKey), publicKey: recipient.publicKey }))));
export async function sealItem(bytes: Uint8Array, recipients: Array<{ publicKey: PublicEncryptionKey }>, revision: number,
  metadata: Record<string, JsonValue>): Promise<SealedItemValue> {
  if (bytes.byteLength > contentLimit) throw new Error('The content exceeds its storage limit.');
  return SealedItem.parse({ revision, updatedAt: new Date().toISOString(), metadata, sealed: await sealFor(bytes, recipients) });
}
// Seals each hidden value of an item on its own, for the same recipients.
export async function sealValues(values: Array<{ name: string; bytes: Uint8Array }>,
  recipients: Array<{ publicKey: PublicEncryptionKey }>, revision: number, metadata: Record<string, JsonValue>): Promise<SealedItemValue> {
  if (values.reduce((total, value) => total + value.bytes.byteLength, 0) > contentLimit)
    throw new Error('The content exceeds its storage limit.');
  const sealed = [];
  for (const value of values) sealed.push({ name: value.name, sealed: await sealFor(value.bytes, recipients) });
  return SealedItem.parse({ revision, updatedAt: new Date().toISOString(), metadata, values: sealed });
}
// Whether every sealed part of the item is sealed for this public key.
export async function sealedFor(item: SealedItemValue, publicKey: PublicEncryptionKey) {
  const id = await thumbprint(publicKey);
  return sealedParts(item).every(part => part.recipients.some(recipient => recipient.header.kid === id));
}
// Opens what is sealed as one document.
export async function openItem(item: SealedItemValue, privateKey: JWK | CryptoKey, publicKey: PublicEncryptionKey) {
  if (!('sealed' in item)) throw new Error('Open the values of this item by name.');
  return open(item.sealed, privateKey, await thumbprint(publicKey));
}
// Opens one hidden value of an item.
export async function openValue(item: SealedItemValue, name: string, privateKey: JWK | CryptoKey, publicKey: PublicEncryptionKey) {
  const value = 'values' in item ? item.values.find(entry => entry.name === name) : undefined;
  if (!value) throw new Error('This item has no hidden value of that name.');
  return open(value.sealed, privateKey, await thumbprint(publicKey));
}
// Seals the same content again for other recipients, as its next revision.
export async function resealItem(item: SealedItemValue, keys: DeviceKeys, recipients: Array<{ publicKey: PublicEncryptionKey }>,
  revision: number) {
  if ('sealed' in item) return sealItem(await openItem(item, keys.privateKey, keys.publicKey), recipients, revision, item.metadata);
  const values = [];
  for (const { name } of item.values) values.push({ name, bytes: await openValue(item, name, keys.privateKey, keys.publicKey) });
  return sealValues(values, recipients, revision, item.metadata);
}
// A line of a principal's export as the holder keeps it: what is sealed is opened and put in its place as content, as a
// stored file's is, so that the file holds what was kept without Foundation. An item's hidden values are put there by
// name. What is not sealed for this device's key stays in the line as it was sealed, and its id is returned.
const ExportedItem = z.object({ resource: z.object({ id: z.string() }), custody: SealedItemRead });
export async function openExportLine(line: string, keys: DeviceKeys): Promise<{ line: string; sealed?: string }> {
  const entry = JSON.parse(line) as Record<string, unknown>;
  if (entry.type !== 'resource' || entry.custody === undefined) return { line };
  const { resource, custody } = ExportedItem.parse(entry);
  if (!(await sealedFor(custody, keys.publicKey))) return { line, sealed: resource.id };
  const { custody: _custody, ...opened } = entry;
  if ('sealed' in custody)
    return { line: JSON.stringify({ ...opened, content: base64(await openItem(custody, keys.privateKey, keys.publicKey)) }) };
  const values = [];
  for (const { name } of custody.values)
    values.push({ name, content: base64(await openValue(custody, name, keys.privateKey, keys.publicKey)) });
  return { line: JSON.stringify({ ...opened, values }) };
}
