import { z } from 'zod';
import { ApplicationMetadata, ApprovalMethod, AwsMethod, ConnectionMetadata, Id, ItemData, JsonObject, MethodDefinition, OAuthMethod, OvhMethod,
  TokenMethod, applicationValue, connectionValue } from './contracts.js';
import type { ItemMetadata, MethodDescription } from './contracts.js';
import { canonical } from './digest.js';
import { connectionMethod, requiresApp } from './connection-methods.js';
import { decode, encode } from './encryption.js';
import { fail } from './errors.js';
import { AwsConnectionMaterial } from './aws.js';
import { ConnectionFacts, connectionFacts } from './connection-facts.js';
import type { ConnectionFactValues } from './connection-facts.js';
import { documentAccount, publicConnectionFields, visibleConnectionFields } from './connection-fields.js';
export { requiresApp } from './connection-methods.js';

const Fields = z.record(z.string().max(100), z.string().max(16384));
export const AppMaterial = z.object({
  format: z.literal(1), methodId: z.string().min(1), generation: Id,
  clientId: z.string().max(1000), clientSecret: z.string().max(16384).optional(), fields: Fields,
}).strict();
export type AppState = z.infer<typeof AppMaterial>;
export const TokenMaterial = z.object({
  accessToken: z.string().min(1).max(16384), refreshToken: z.string().min(1).max(16384).optional(),
  expiresAt: z.number().nullable(), refreshExpiresAt: z.number().optional(), scopes: z.array(z.string()),
  requestedScopes: z.array(z.string()).optional(),
  account: z.string(), accountVerified: z.boolean().optional(),
  scopesStatus: z.enum(['unknown', 'requested', 'reported']).optional(), extra: Fields, facts: JsonObject,
}).strict();
// A connection as its holders use it. What is sealed of it leaves out its method: the metadata names the method by id,
// and the method itself is read from where it is kept.
const materialMetadata = {
  format: z.literal(3), methodId: z.string().min(1), method: MethodDefinition, generation: Id,
  appId: Id.nullable(), appGeneration: Id.nullable(),
  state: z.literal('reconnect').optional(),
};
const unusedMaterial = z.never().optional();
export const ConnectionMaterial = z.union([
  z.object({ ...materialMetadata, method: OAuthMethod, oauth: TokenMaterial.optional(), requestedScopes: z.array(z.string()).optional(),
    implicitApp: AppMaterial.optional(),
    fields: Fields.optional(), aws: unusedMaterial }).strict(),
  z.object({ ...materialMetadata, method: TokenMethod, fields: Fields,
    facts: ConnectionFacts.optional(), oauth: unusedMaterial, aws: unusedMaterial }).strict(),
  z.object({ ...materialMetadata, method: ApprovalMethod, fields: Fields,
    oauth: unusedMaterial, aws: unusedMaterial }).strict(),
  z.object({ ...materialMetadata, method: OvhMethod, fields: Fields, requestedScopes: z.array(z.string()).optional(),
    oauth: unusedMaterial, aws: unusedMaterial }).strict(),
  z.object({ ...materialMetadata, method: AwsMethod, aws: AwsConnectionMaterial,
    oauth: unusedMaterial, fields: unusedMaterial }).strict(),
]).superRefine((value, ctx) => {
  if ('implicitApp' in value && value.implicitApp &&
    (value.method.kind !== 'oauth' || value.method.config.application !== 'implicit' || value.implicitApp.methodId !== value.methodId))
    ctx.addIssue({ code: 'custom', message: 'Keep the registered client with its implicit OAuth connection.' });
  if (value.method.kind === 'oauth' && value.fields) {
    try { publicConnectionFields(value.method.config.fields, value.fields); }
    catch { ctx.addIssue({ code: 'custom', path: ['fields'], message: 'Keep only declared public settings in the connection.' }); }
  }
  if (requiresApp(value.method) && (!value.appId || !value.appGeneration))
    ctx.addIssue({ code: 'custom', message: 'Bind the application required by this connection.' });
  if (!requiresApp(value.method) && value.appId !== null)
    ctx.addIssue({ code: 'custom', message: 'Use an application only when the connection requires one.' });
  if (Boolean(value.appId) !== Boolean(value.appGeneration))
    ctx.addIssue({ code: 'custom', message: 'Bind the application and its generation together.' });
  if (value.method.kind === 'oauth' && value.method.config.grantType === 'client_credentials' &&
    !('requestedScopes' in value && value.requestedScopes) && !value.oauth?.requestedScopes)
    ctx.addIssue({ code: 'custom', message: 'Keep the selected scopes for client credentials renewal.' });
});
export type ConnectionState = z.infer<typeof ConnectionMaterial>;

export async function connectionMetadata(state: ConnectionState, facts: ConnectionFactValues = connectionFacts(state)) {
  const { outputs } = connectionMethod(state.method);
  const fields = state.method.kind !== 'aws' && state.fields ? visibleConnectionFields(state.method.config.fields, state.fields) : {};
  return ConnectionMetadata.parse({
    methodId: state.methodId, methodKind: state.method.kind, generation: state.generation, appId: state.appId,
    accountId: facts.accountVerified ? facts.accountId : null,
    accountVerified: facts.accountVerified,
    scopes: facts.scopes, scopesStatus: facts.scopesStatus,
    outputs, state: state.state ?? 'ready',
    ...(Object.keys(fields).length ? { fields } : {}),
    ...facts.details,
  });
}
// What is kept beside the sealed tokens of an item that holds this connection, or beside an application's credentials:
// each is the item's one hidden value, as large as what is sealed.
export const connectionItem = (connection: z.infer<typeof ConnectionMetadata>, bytes: Uint8Array): ItemMetadata =>
  ItemData.parse({ values: [{ name: connectionValue, hidden: true, bytes: bytes.byteLength }], connection });
export const applicationItem = (application: z.infer<typeof ApplicationMetadata>, bytes: Uint8Array): ItemMetadata =>
  ItemData.parse({ values: [{ name: applicationValue, hidden: true, bytes: bytes.byteLength }], application });

// Whether what is entered for a method is kept as the values of an item: the fields a person or a machine enters, which
// Foundation neither obtains nor renews at the service.
export const keepsFields = (method: MethodDescription): method is Extract<MethodDescription, { kind: 'token' | 'approval' }> =>
  method.kind === 'token' || method.kind === 'approval';
// The account a document entered for a method names, kept as a shown value of this name beside the method's fields.
export const accountValue = 'account';
type FieldValue = { name: string; hidden: false; text: string } | { name: string; hidden: true; bytes: Uint8Array };
// The values of an item used with such a method, from what was entered for it: each field that holds something, a
// secret one hidden, and the account a document among them names.
export function fieldValues(state: ConnectionState): FieldValue[] {
  if (!keepsFields(state.method) || !state.fields) throw new Error('Keep the tokens of this connection as its one hidden value.');
  const fields = state.fields;
  const values = state.method.config.fields.filter(field => fields[field.name]).map((field): FieldValue =>
    field.secret === false ? { name: field.name, hidden: false, text: fields[field.name]! }
      : { name: field.name, hidden: true, bytes: encode(fields[field.name]!) });
  const { account } = connectionLabels(state);
  return account && !values.some(value => value.name === accountValue)
    ? [...values, { name: accountValue, hidden: false, text: account }] : values;
}
// What was entered for a method, from the values of the item that keeps it, as its holder uses and changes it. A field
// the item has no value for was not entered, and is left to the method: to its default, or to being asked for.
const noGeneration = '00000000-0000-4000-8000-000000000000';
export function fieldConnection(methodId: string, method: MethodDescription, values: Array<{ name: string; text: string }>) {
  if (!keepsFields(method)) fail(409, 'reconnect_required', 'Reconnect this service with the current connection format.');
  const fields = Object.fromEntries(method.config.fields.flatMap(field => {
    const text = values.find(value => value.name === field.name)?.text;
    return text === undefined ? [] : [[field.name, text]];
  }));
  const state = ConnectionMaterial.safeParse({ format: 3, methodId, method, generation: noGeneration, appId: null, appGeneration: null, fields });
  if (!state.success) fail(409, 'reconnect_required', 'Reconnect this service with the current connection format.');
  return state.data;
}

// The account a connection's sealed document names, which only its holders can read. The server stores it as given; it
// carries no authority. What a connection's method and settings are called is read from the method.
export const ConnectionLabels = z.object({ account: z.string().max(2000) }).strict();
export type ConnectionLabelValues = z.infer<typeof ConnectionLabels>;
export function connectionLabels(state: ConnectionState): ConnectionLabelValues {
  const account = state.method.kind === 'token' && state.method.config.account && state.fields
    ? documentAccount(state.method.config.account, state.fields) : '';
  return { account };
}
// The settings of a connection as people read them: its visible fields, with the labels its method gives them.
export const ConnectionSettings = z.array(z.object({ name: z.string(), label: z.string(), value: z.string() }).strict());
export function connectionSettings(method: MethodDescription, fields: Record<string, string>): z.infer<typeof ConnectionSettings> {
  const definitions = connectionMethod(method).fields;
  return definitions.filter(field => fields[field.name]).map(field => ({ name: field.name, label: field.label,
    value: field.choices?.find(choice => choice.value === fields[field.name])?.label ?? fields[field.name]! }));
}

// What is kept of a connection: everything but its method, which is read from where it is kept.
export function keptConnection(state: ConnectionState) {
  const { methodId: _methodId, method: _method, ...kept } = state;
  return JsonObject.parse(kept);
}
export const sealedConnection = (state: ConnectionState) => encode(canonical(keptConnection(state)));
// A connection kept without its method, with the method it is used with.
export function withMethod(kept: unknown, methodId: unknown, method: MethodDescription) {
  const state = kept && typeof kept === 'object' && !('methodId' in kept) && !('method' in kept)
    ? ConnectionMaterial.safeParse({ ...kept, methodId, method }) : null;
  if (!state?.success) fail(409, 'reconnect_required', 'Reconnect this service with the current connection format.');
  return state.data;
}
// A connection opened with the method its item names.
export const openConnection = (bytes: Uint8Array, metadata: Record<string, unknown>, method: MethodDescription) =>
  withMethod(JSON.parse(decode(bytes)), ItemData.parse(metadata).connection?.methodId, method);

