import type { KeyholderClient } from './types.js';
import { connectionOperations } from './connections.js';
import { itemOperation } from './items.js';

export function keyholderOperations(client: KeyholderClient) {
  const operations = connectionOperations(client);
  operations.set('item.save', itemOperation(client));
  return operations;
}
