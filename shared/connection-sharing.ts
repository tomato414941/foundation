import { z } from 'zod';
import { ItemSharePermission } from './contracts.js';
import { KeyUpdates } from './protocol.js';

export const ConnectionShare = z.object({
  permission: ItemSharePermission.nullable(),
  protection: KeyUpdates.valueType.optional(),
}).strict();
