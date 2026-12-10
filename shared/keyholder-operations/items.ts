import { ItemSave } from '../operations.js';
import { ItemData, Resource } from '../contracts.js';
import type { JsonValue } from '../contracts.js';
import type { ItemValueInput } from '../client.js';
import { encode } from '../encryption.js';
import type { KeyholderClient, KeyholderOperation } from './types.js';

const text = (bytes: Uint8Array) => new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
export function itemOperation(client: KeyholderClient): KeyholderOperation {
  return { continue: async (plan, material) => {
    const destination = ItemSave.parse(plan.input);
    const previous = destination.resourceId ? await client.custody.latest(destination.resourceId) : undefined;
    if (previous && previous.version !== destination.version) throw new Error('This item changed. Reload it before saving.');
    // A value that is not given keeps what it held: a hidden one stays as it is sealed, when this device can open it,
    // and one shown now that was hidden is opened here.
    const held = previous ? ItemData.parse(previous.content.metadata).values : [];
    const values: ItemValueInput[] = [];
    for (const { name, hidden } of destination.values) {
      const entry = material.values?.find(item => item.name === name);
      const source = entry && 'kept' in entry ? entry.kept : name;
      const given = entry && 'value' in entry ? entry.value : undefined;
      const before = held.find(item => item.name === source);
      if (given === undefined && !before) throw new Error('Enter the value named ' + name + '.');
      if (hidden) {
        values.push(given === undefined ? before!.hidden ? { name, hidden, kept: before!.name } : { name, hidden, bytes: encode(before!.text) }
          : { name, hidden, bytes: typeof given === 'string' ? encode(given) : given });
        continue;
      }
      const value = given ?? (before!.hidden ? previous!.opens ? await client.custody.value(previous!.content, before!.name) : undefined : before!.text);
      if (value === undefined) throw new Error('Enter the value named ' + name + '.');
      if (value instanceof Blob) throw new Error('Show only a value that is text: ' + name + '.');
      try { values.push({ name, hidden, text: typeof value === 'string' ? value : text(value) }); }
      catch { throw new Error('Show only a value that is text: ' + name + '.'); }
    }
    // The method an item's values are used with stays with it.
    const kept = previous ? ItemData.parse(previous.content.metadata) : undefined;
    const method = kept?.kind === 'connection' && kept.connection.kind === 'entered' ? kept.connection.methodId : undefined;
    const resource = await client.custody.saveItem({ id: destination.resourceId ?? crypto.randomUUID(), ownerId: destination.ownerId },
      destination.name, values, { previous, method,
      commit: async write => Resource.parse((await client.commit(plan, write as unknown as JsonValue)).result) });
    return { kind: 'saved' as const, resource, operationId: plan.id };
  } };
}
