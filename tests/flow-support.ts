import assert from 'node:assert/strict';
import type { z } from 'zod';
import { delegatedFixture, MemoryJournal } from './delegation-support.js';
import { createContext } from '../server/context.js';
import { buildApp } from '../server/app.js';
import { DomainError } from '../server/errors.js';
import type { OutboundRequest, OutboundResponse, Transport } from '../server/transport.js';
import { CustodyClient } from '../shared/client.js';
import type { JsonApi } from '../shared/client.js';
import { ConnectionClient } from '../shared/connection-client.js';
import { OperationClient } from '../shared/operation-client.js';
import type { ConnectionFlow } from '../shared/connection-client.js';
import { CatalogMethod, Resource, listOf } from '../shared/contracts.js';
import { canonical } from '../shared/digest.js';
import { AppMaterial } from '../shared/connections.js';
import { connectionMethod } from '../shared/connection-methods.js';
import { visibleConnectionFields } from '../shared/connection-fields.js';
import { decode, encode } from '../shared/encryption.js';
import { Connections } from '../runtime/connections.js';
import { HttpBroker } from '../runtime/broker.js';
import { openInputs } from '../runtime/inputs.js';
import type { InjectionInput } from '../shared/contracts.js';
import type { AwsConnectionProvider } from '../runtime/aws.js';
import type { AwsConnectionRequest } from '../shared/aws.js';

export const jsonResponse = (value: unknown): OutboundResponse => ({ status: 200,
  headers: { 'content-type': 'application/json' }, body: encode(JSON.stringify(value)) });
export async function flowFixture(respond: (request: OutboundRequest) => OutboundResponse | Promise<OutboundResponse>
  = () => jsonResponse({ ok: true }), aws?: AwsConnectionProvider) {
  const f = await delegatedFixture();
  const context = await createContext(f.config, { db: f.db, mailer: f.mailer });
  const app = await buildApp(context);
  const requests: OutboundRequest[] = [];
  const transport: Transport = { async send(request) { requests.push(request); return respond(request); } };
  const api = (token: string, remoteAddress?: string): JsonApi => ({ async json<T>(path: string,
    options: { method?: string; body?: unknown } = {}, schema?: z.ZodType<T>): Promise<T> {
    const result = await app.inject({ method: (options.method ?? 'GET') as 'GET', url: path,
      ...(remoteAddress ? { remoteAddress } : {}),
      headers: { authorization: 'Bearer ' + token },
      ...(options.body !== undefined ? { payload: options.body as object } : {}) });
    const value = result.statusCode === 204 ? null : result.json();
    if (result.statusCode >= 400) throw new DomainError(result.statusCode, value.error.code, value.error.message);
    return schema ? schema.parse(value) : value as T;
  },
  async bytes(path: string) {
    const result = await app.inject({ url: path, ...(remoteAddress ? { remoteAddress } : {}), headers: { authorization: 'Bearer ' + token } });
    if (result.statusCode >= 400) throw new DomainError(result.statusCode, result.json().error.code, result.json().error.message);
    return new Uint8Array(result.rawPayload);
  },
  async put(path: string, body: Uint8Array) {
    const result = await app.inject({ method: 'PUT', url: path, ...(remoteAddress ? { remoteAddress } : {}), payload: Buffer.from(body),
      headers: { authorization: 'Bearer ' + token, 'content-type': 'application/octet-stream' } });
    if (result.statusCode >= 400) throw new DomainError(result.statusCode, result.json().error.code, result.json().error.message);
  } });
  const client = new CustodyClient(api(f.owner.token), f.config.origin, f.owner.actor.id, f.owner.keys);
  const flows = new Map<string, ConnectionFlow>();
  const connections = new ConnectionClient(client, { async get(id) { return structuredClone(flows.get(id) ?? null); },
    async put(flow) { flows.set(flow.id, structuredClone(flow)); } }, transport, 'cli');
  const operations = new OperationClient(client, connections);
  // The owner's own machine opens connections and renews their tokens, as the CLI does.
  const journal = new MemoryJournal();
  const runtimeConnections = new Connections(client, new HttpBroker(api(f.owner.token)).connections(), journal, transport, aws);
  const method = async (id: string) => {
    const catalog = await client.api.json('/api/connection-methods', {}, listOf(CatalogMethod));
    const selected = catalog.items.find(item => item.id === id)!;
    assert.ok(selected, id);
    const { id: _id, builtin: _builtin, availability: _availability, registration: _registration, defaultName: _defaultName, ...definition } = selected;
    return definition;
  };
  const saveApp = async (methodId: string, name = 'Application', fields = {}) => {
    const material = AppMaterial.parse({ format: 1, methodId, clientId: 'application-id',
      clientSecret: 'application-secret', generation: crypto.randomUUID(), fields });
    return client.saveApplication({ id: crypto.randomUUID(), ownerId: f.owner.actor.id }, name, encode(canonical(material)), {
      methodId, clientId: material.clientId, generation: material.generation,
      fields: visibleConnectionFields(connectionMethod(await method(methodId)).fields, fields),
    });
  };
  // An item with one hidden value, saved and opened as the owner's device does.
  const keepValue = (name: string, value: string, options: { id?: string; previous?: Awaited<ReturnType<CustodyClient['read']>> } = {}) =>
    client.saveItem({ id: options.id ?? crypto.randomUUID(), ownerId: f.owner.actor.id }, name,
      [{ name: 'value', hidden: true, bytes: encode(value) }], { previous: options.previous });
  const openValue = async (id: string) => decode((await client.itemValue((await client.read(id)).content)).bytes);
  async function start(input: { methodId: string; fields?: Record<string, string>; name?: string;
    scopes?: string[];
    connectionId?: string; appId?: string; aws?: AwsConnectionRequest }) {
    const { fields, scopes, aws, ...configuration } = input;
    return operations.perform({ name: 'connection.connect', input: { ...configuration,
      name: input.name ?? 'Account', ownerId: f.owner.actor.id,
      ...(scopes ? { scopes } : {}) } }, { fields, scopes, aws });
  }
  async function saveConnection(input: Parameters<typeof start>[0]) {
    const result = await start(input);
    if (!('kind' in result) || result.kind !== 'saved') throw new Error('Expected saved credentials.');
    return result.resource;
  }
  async function authorize(input: Parameters<typeof start>[0]) {
    const result = await start(input);
    if (!('kind' in result) || result.kind !== 'authorize') throw new Error('Expected browser authorization.');
    return result;
  }
  async function saved(id: string) {
    const result = await connections.progress(id);
    if (result.kind !== 'connected') throw new Error('Expected saved credentials.');
    return client.api.json('/api/resources/' + result.id, {}, Resource);
  }
  async function tick(id: string) { return connections.progress(id); }
  async function inputs(list: InjectionInput[]) { return openInputs(client, runtimeConnections, list); }
  // A command on the owner's machine that sends a connection's output as its bearer token.
  async function http(id: string, output: string, url = 'https://api.example.com/items') {
    try {
      const { environment } = await inputs([{ name: 'TOKEN', source: { id, output } }]);
      await transport.send({ url, method: 'GET', headers: { authorization: 'Bearer ' + environment.TOKEN } });
      return { ok: true as const };
    } catch (error) {
      if (error instanceof DomainError) return { ok: false as const, error: { code: error.code } };
      throw error;
    }
  }
  return { ...f, ...context, context, app, api, client, connections, operations, runtimeConnections, journal, requests,
    method, saveApp, keepValue, openValue, start, authorize, saveConnection, tick, saved, inputs, http, transport, flows,
    async close() { await app.close(); await f.close(); } };
}
