import type { RegisteredForm } from './types';
import { connectionForm } from './connections';
import { itemForm } from './items';

export const operationForms = new Map<string, RegisteredForm>([
  ['connection.connect', connectionForm], ['app.save', connectionForm],
  ['item.save', itemForm],
]);
