import { ItemSave } from '../operations.js';
import { ItemData, Resource } from '../contracts.js';
import type { JsonValue } from '../contracts.js';
import type { ItemValueInput } from '../client.js';
import { encode } from '../encryption.js';
import type { KeyholderClient, KeyholderOperation } from './types.js';

const text = (bytes: Uint8Array) => new TextDecoder('utf-8', { fatal: true }).decode(bytes);
export function itemOperation(client: KeyholderClient): KeyholderOperation {
  return { continue: async (plan, material) => {
    const destination = ItemSave.parse(plan.input);
    const previous = destination.resourceId ? await client.custody.latest(destination.resourceId) : undefined;
    if (previous && previous.version !== destination.version) throw new Error('This item changed. Reload it before saving.');
    // A value that is not given keeps what it held, when this device can open it.
    const held = previous?.opens ? await client.custody.values(previous.content) : [];
    const values = destination.values.map(({ name, hidden }): ItemValueInput => {
      const given = material.values?.find(entry => entry.name === name)?.value;
      const before = held.find(entry => entry.name === name);
      const value = given ?? (before?.hidden ? before.bytes : before?.text);
      if (value === undefined) throw new Error('Enter the value named ' + name + '.');
      if (hidden) return { name, hidden, bytes: typeof value === 'string' ? encode(value) : value };
      try { return { name, hidden, text: typeof value === 'string' ? value : text(value) }; }
      catch { throw new Error('Show only a value that is text: ' + name + '.'); }
    });
    // The method an item's values are used with stays with it.
    const method = previous ? ItemData.parse(previous.content.metadata).method : undefined;
    const resource = await client.custody.saveItem({ id: destination.resourceId ?? crypto.randomUUID(), ownerId: destination.ownerId },
      destination.name, values, { previous, method,
      commit: async write => Resource.parse((await client.commit(plan, write as unknown as JsonValue)).result) });
    return { kind: 'saved' as const, resource, operationId: plan.id };
  } };
}
