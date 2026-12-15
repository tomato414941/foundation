import { z } from 'zod';
import * as C from '../../shared/contracts.js';
import { ResourceTransfer } from '../../shared/protocol.js';
import { fail } from '../errors.js';
import { DefinitionRegistry } from '../definitions.js';
import type { OperationServices } from '../builtin-definitions.js';
import { idInput, withId, ok } from './support.js';

export function defineResources(definitions: DefinitionRegistry, services: Pick<OperationServices, 'authorization' | 'resources' | 'relations' | 'custody'>) {
  const { authorization, resources, relations, custody } = services;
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
  const transferResource = ResourceTransfer.extend({ id: C.Id });
  definitions.define('resource.transfer', transferResource, ['項目を譲る', 'Transfer an item'], async (who, input) => {
    const row = await resources.get(input.id);
    await authorization.requireResource(who, row, 'transfer');
    if (input.content) {
      return resources.view(who, await custody.transfer(who, input.to,
        { id: row.id, name: row.name, ownerId: input.to, version: input.version, content: input.content }));
    }
    return resources.view(who, await relations.transferResource(who, row.id, input.to, input.version));
  });
  bind({ name: 'resource.transfer', method: 'POST', path: '/api/resources/:id/transfer', schema: { params: C.IdParams,
    body: ResourceTransfer, response: { 200: C.Resource } }, input: withId });
}
