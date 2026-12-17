import { z } from 'zod';
import * as C from '../../shared/contracts.js';
import * as P from '../../shared/protocol.js';
import { AppSave, AuthorizeConnection, ConnectService, ItemSave } from '../../shared/operations.js';
import { canonical } from '../../shared/digest.js';
import { connectionMethod, selectScopes } from '../../shared/connection-methods.js';
import { publicConnectionFields, ConnectionFieldError } from '../../shared/connection-fields.js';
import type { Custody } from '../custody.js';
import { fail } from '../errors.js';
import { DefinitionRegistry } from '../definitions.js';
import { connectionOf, serviceMethod } from '../resources.js';
import { keepsFields } from '../../shared/connections.js';
import type { OperationServices } from '../builtin-definitions.js';
import { keyholder } from './support.js';

export function defineConnections(definitions: DefinitionRegistry,
  services: Pick<OperationServices, 'resources' | 'custody' | 'catalog' | 'relations'>) {
  const { resources, custody, catalog, relations } = services;
  const bind = definitions.bind.bind(definitions);
  // A value sealed for those who may open it, saved under its current owner.
  definitions.define('custody.write', P.ProtectedWrite, ['機密情報を保存する', 'Save private content'], async (who, input) => resources.view(who, await custody.put(who, input)));
  bind({ name: 'custody.write', method: 'PUT', path: '/api/resources/:id/custody', schema: { params: C.IdParams,
    body: P.ProtectedWrite, response: { 200: C.Resource } }, input: (params, body) => {
      const input = P.ProtectedWrite.parse(body);
      if (params.id !== input.id) fail(400, 'wrong_resource', 'Save the sealed content at its own item.');
      return input;
    } });
  const reviewFields = (input: Record<string, C.JsonValue>) => {
    const method = catalog.method(z.string().parse(input.methodId));
    if (input.fields === undefined) return input;
    try { return { ...input, fields: publicConnectionFields(connectionMethod(method).fields, z.record(z.string(), z.string()).parse(input.fields)) }; }
    catch (error) { if (error instanceof ConnectionFieldError) fail(400, error.code, error.message); throw error; }
  };
  // Saved secrets carry over when a connection changes its method, so keep it with the service it belongs to.
  const sameService = async (input: { connectionId?: string; methodId: string }) => {
    if (!input.connectionId) return;
    const previous = String(serviceMethod(await resources.get(input.connectionId)));
    if (previous === input.methodId) return;
    const services = catalog.servicesForMethod(previous);
    const next = new Set(catalog.servicesForMethod(input.methodId).map(service => service.id));
    if (services.length && !services.some(service => next.has(service.id)))
      fail(409, 'service_changed', 'Create a new connection for another service.');
  };
  const requireFields = (input: { methodId: string; fields?: Record<string, string> },
    saved: Record<string, string> | undefined) => {
    reviewFields({ methodId: input.methodId, fields: saved ?? {} });
    const fields = saved ?? {};
    if (Object.entries(input.fields ?? {}).some(([key, value]) => value && fields[key] !== value))
      fail(409, 'operation_changed', 'Use the service settings approved by this operation.');
  };
  const savePrivate = async (who: Parameters<Custody['put']>[0], input: z.infer<typeof ItemSave> | z.infer<typeof AppSave>,
    proof: C.JsonValue) => {
    const write = P.ProtectedWrite.parse(proof), saved = C.ItemData.safeParse(write.content.metadata).data;
    if (write.ownerId !== input.ownerId || write.name !== input.name ||
      (input.resourceId && write.id !== input.resourceId) || write.version !== input.version ||
      (!input.resourceId && await resources.db.one('SELECT 1 FROM resources WHERE id=$1', [write.id])))
      fail(409, 'operation_changed', 'Save the item prepared by this operation.');
    if ('methodId' in input) {
      const application = saved?.kind === 'application' ? saved.application : undefined;
      if (!application || application.methodId !== input.methodId || application.clientId !== input.clientId)
        fail(409, 'operation_changed', 'Save the application prepared by this operation.');
      requireFields(input, application.fields);
    }
    // An item is saved with the values the operation names, each hidden or shown as it says. It holds either plain
    // values or entered connection values for the same method it already had.
    if ('values' in input) {
      const enteredMethod = saved?.kind === 'connection' && saved.connection.kind === 'entered' ? saved.connection.methodId : null;
      const existing = input.resourceId ? await resources.get(input.resourceId) : null;
      const existingConnection = existing ? connectionOf(existing) : null;
      const existingEntered = existingConnection?.kind === 'entered' && typeof existingConnection.methodId === 'string'
        ? existingConnection.methodId : null;
      if (!saved || (saved.kind !== 'values' && enteredMethod === null) ||
        (existing && (existing.kind !== 'item' || (existing.data.kind !== 'values' && existingEntered === null))) ||
        enteredMethod !== existingEntered ||
        canonical(saved.values.map(({ name, hidden }) => ({ name, hidden }))) !== canonical(input.values))
        fail(409, 'operation_changed', 'Save the values named by this operation.');
    }
    return resources.view(who, await custody.put(who, write));
  };
  definitions.define('item.save', ItemSave, ['アイテムを保存する', 'Save an item'], keyholder,
    { keyholder: true, configure: ['name'],
      complete: (who, input, proof) => savePrivate(who, input, proof) });
  definitions.define('app.save', AppSave, ['アプリを保存する', 'Save an application'], keyholder,
    { keyholder: true, configure: ['name', 'clientId', 'fields'],
      secret: pointer => pointer === '/clientSecret' || /^\/fields\/[^/]+$/.test(pointer),
      review: async (_who, input) => reviewFields(input), resolve: async (_who, input) => reviewFields(input),
      complete: (who, input, proof) => savePrivate(who, input, proof) });
  // A connection's users open it on their own machines beyond whoever uses what its owner holds. Approving them draws
  // their lines at once; the device that approves seals the connection for them right after.
  definitions.define('connection.authorize', AuthorizeConnection, ['接続の使用を許可する', 'Authorize connection use'],
    async (who, input) => resources.db.transaction(async connection => {
      await connection.query('SELECT pg_advisory_xact_lock(736023743)');
      const row = await resources.get(input.connectionId, connection);
      if (!serviceMethod(row) || row.version !== input.version || row.owner_id !== input.ownerId)
        fail(409, 'operation_changed', 'Change permissions for the current connection.');
      await relations.openers(who, row, input.users, connection);
      return resources.view(who, await resources.get(row.id, connection));
    }));
  definitions.define('connection.connect', ConnectService, ['サービスに接続する', 'Connect a service'], keyholder,
    { keyholder: true, continuation: 'connection', configure: ['name', 'appId', 'clientId', 'users', 'fields', 'scopes'],
      secret: pointer => pointer === '/clientSecret' || /^\/fields\/[^/]+$/.test(pointer),
      review: async (_who, input) => {
        catalog.method(z.string().parse(input.methodId));
        await sameService(z.object({ connectionId: C.Id.optional(), methodId: z.string() }).parse(input));
        return reviewFields(input);
      },
      resolve: async (who, input) => {
        catalog.method(input.methodId);
        if (input.connectionId) {
          const existing = await resources.get(input.connectionId);
          if (existing.owner_id !== input.ownerId) fail(409, 'operation_changed', 'Use the owner of this connection.');
          await resources.authorization.requireResource(who, existing, 'update');
        } else await resources.authorization.requirePrincipal(who, input.ownerId, 'create_item');
        await sameService(input);
        return reviewFields(input);
      },
      complete: async (who, input, proof) => {
        await sameService(input);
        const method = catalog.method(input.methodId), write = P.ProtectedWrite.parse(proof);
        const saved = C.ItemData.safeParse(write.content.metadata).data;
        if (!saved || saved.kind !== 'connection' || write.ownerId !== input.ownerId ||
          write.name !== (input.name ?? method.name) || input.connectionId && write.id !== input.connectionId)
          fail(409, 'operation_changed', 'Save the connection approved by this operation.');
        // What is entered for the method is saved as an entered connection with its fields as values, and tokens
        // Foundation keeps for it as a managed connection.
        if (keepsFields(method)) {
          if (saved.connection.kind !== 'entered' || saved.connection.methodId !== input.methodId)
            fail(409, 'operation_changed', 'Save the connection approved by this operation.');
          requireFields(input, Object.fromEntries(saved.values.flatMap(value => !value.hidden &&
            method.config.fields.some(field => field.name === value.name && field.secret === false) ? [[value.name, value.text]] : [])));
        } else {
          if (saved.connection.kind !== 'managed' || saved.connection.methodId !== input.methodId ||
            saved.connection.methodKind !== method.kind ||
            saved.connection.appId !== (input.appId ?? null) || saved.connection.state !== 'ready')
            fail(409, 'operation_changed', 'Save the connection approved by this operation.');
          requireFields(input, saved.connection.fields);
          if (input.scopes && (method.kind === 'oauth' || method.kind === 'ovh') &&
            canonical([...selectScopes(method.config.scopes, input.scopes)].sort()) !== canonical([...saved.connection.scopes].sort()))
            fail(409, 'operation_changed', 'Save the service permissions approved by this operation.');
        }
        // Its users, when approved with it, are let in once it is saved; the device that saved it seals it for them.
        const row = await resources.db.transaction(async connection => {
          const saved = await custody.put(who, write, connection);
          if (input.users) await relations.openers(who, saved, input.users, connection);
          return saved;
        });
        return { kind: 'connected', id: row.id,
          metadata: saved.connection.kind === 'managed' ? saved.connection : { kind: 'entered', methodId: input.methodId, methodKind: method.kind } };
      } });
}
