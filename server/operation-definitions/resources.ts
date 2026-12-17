import { z } from 'zod';
import * as C from '../../shared/contracts.js';
import { fail } from '../errors.js';
import { DefinitionRegistry } from '../definitions.js';
import type { OperationServices } from '../builtin-definitions.js';
import { idInput, ok } from './support.js';

export function defineResources(definitions: DefinitionRegistry, services: Pick<OperationServices, 'authorization' | 'resources'>) {
  const { authorization, resources } = services;
  const bind = definitions.bind.bind(definitions);
  definitions.define('resource.update', z.object({ id: C.Id, changes: C.UpdateResource }).strict(),
    ['項目を変更する', 'Change an item'], async (who, { id, changes: body }) => {
      let row = await resources.get(id);
      await authorization.requireResource(who, row, 'update');
      if (body.version !== row.version) fail(409, 'changed', 'This item changed. Reload it before saving.');
      if (body.name && body.name !== row.name) {
        await authorization.requireResource(who, row, 'rename');
        row = await resources.rename(who, row, body.name);
      }
      return resources.view(who, row);
    });
  bind({ name: 'resource.update', method: 'PATCH', path: '/api/resources/:id', schema: { params: C.IdParams,
    body: C.UpdateResource, response: { 200: C.Resource } }, input: (params, body) => ({ id: params.id, changes: body }) });
  definitions.define('resource.delete', idInput, ['項目を削除する', 'Delete an item'], async (who, input) => {
    await resources.delete(who, await resources.get(input.id));
    return ok();
  });
  bind({ name: 'resource.delete', method: 'DELETE', path: '/api/resources/:id', schema: { params: C.IdParams,
    querystring: z.object({}).strict(), response: { 200: C.Ok } }, input: params => params });
}
