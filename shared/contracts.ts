import './jitless.js';
import { z } from 'zod';
import { decodeProtectedHeader } from 'jose';
import { AwsConnectionInfo } from './aws.js';

export const Id = z.uuid();
export const Name = z
  .string()
  .trim()
  .min(1)
  .max(200)
  .regex(/^[^\u0000-\u001f\u007f]+$/u);
export const Time = z.iso.datetime();
export const Json = z.json();
export type JsonValue = z.infer<typeof Json>;
export const JsonObject = z.record(z.string(), Json);
export const Locale = z.enum(['ja', 'en']);
export const Action = z.enum([
  'read',
  'create',
  'update',
  'delete',
  'share',
  'transfer',
  'reveal',
  'use',
  'manage_credentials',
  'export',
]);
export type ActionName = z.infer<typeof Action>;
// The role that gives an action on its own, read "subject is the role of object". Which roles a type has is the
// authorization schema's.
export const RoleOf = {
  read: 'reader',
  create: 'creator',
  update: 'editor',
  delete: 'deleter',
  share: 'sharer',
  transfer: 'transferrer',
  reveal: 'revealer',
  use: 'user',
  manage_credentials: 'credential_manager',
  export: 'exporter',
} as const satisfies Record<ActionName, string>;
export const ResourceKind = z.enum([
  'item',
  'service',
  'method',
]);
export type ResourceKindName = z.infer<typeof ResourceKind>;
export const PublicKey = z
  .object({
    kty: z.literal('EC'),
    crv: z.literal('P-256'),
    x: z.string().min(40).max(50),
    y: z.string().min(40).max(50),
  })
  .strict();
export type PublicEncryptionKey = z.infer<typeof PublicKey>;
const WrappedKeyHeader = z.object({ alg: z.literal('dir'), enc: z.literal('A256GCM'), sub: Id }).strict();
export const WrappedKey = z.string().max(16384)
  .regex(/^[A-Za-z0-9_-]+\.\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{22}$/)
  .refine(value => {
    try {
      return WrappedKeyHeader.safeParse(decodeProtectedHeader(value)).success;
    } catch {
      return false;
    }
  }, 'Use an A256GCM JWE for the wrapped encryption key.')
  .brand<'WrappedEncryptionKey'>();
export type WrappedEncryptionKey = z.infer<typeof WrappedKey>;
// The content key of what is sealed, wrapped for each recipient, who is found by the id of its public key.
export const SealedRecipients = z
  .array(
    z.object({
      encrypted_key: z.string().max(2048),
      header: z.object({ kid: z.string().regex(/^[A-Za-z0-9_-]{1,64}$/), epk: PublicKey.optional(), alg: z.string().optional() }).passthrough(),
    }),
  )
  .min(1)
  .max(100);
export const Sealed = z
  .object({
    protected: z.string().max(2048),
    iv: z.string().max(64),
    ciphertext: z.string().max(2_000_000),
    tag: z.string().max(64),
    aad: z.string().max(2048).optional(),
    recipients: SealedRecipients,
  })
  .strict();
export type SealedContent = z.infer<typeof Sealed>;
export const Recipient = z.object({ id: Id, name: Name, publicKey: PublicKey });

export const Principal = z.object({
  id: Id,
  name: Name,
  // Whom this principal belongs to, if anyone: its owner acts as it.
  owner: z.object({ id: Id, name: Name }).nullable(),
  createdAt: Time,
  // What the reader may do with this principal itself.
  permissions: z.array(Action),
  createKinds: z.array(ResourceKind),
  // What the reader may do with the items this principal holds, for each kind, because the principal holds them.
  // An item may let in more than this.
  items: z.partialRecord(ResourceKind, z.array(Action)).optional(),
  publicKey: PublicKey.nullable(),
});
export type PrincipalView = z.infer<typeof Principal>;
export const Credential = z.object({
  id: Id,
  kind: z.enum(['passkey', 'email', 'key']),
  name: z.string(),
  createdAt: Time,
  lastUsedAt: Time.nullable(),
  expiresAt: Time.nullable(),
  // Whether this way in carries the principal's wrapped encryption key, so it can open encrypted values.
  canOpen: z.boolean(),
});
// A line: the subject is the relation of the object ("A is the delegate of B"). The object is a principal
// or a thing; the relation is a role its type declares in the authorization schema.
export const RelationName = z.string().regex(/^[a-z][a-z_]*[a-z]$/).max(64);
export const RelationInput = z.object({ subjectId: Id, relation: RelationName, objectId: Id }).strict();
export const ObjectType = z.enum(['principal', ...ResourceKind.options]);
export const Relation = RelationInput.extend({
  objectType: ObjectType,
  subjectName: Name,
  objectName: Name,
  createdAt: Time,
});
export const ApiError = z.object({
  error: z.object({ code: z.string(), message: z.string(), details: Json.optional() }),
});
export const Ok = z.object({ ok: z.literal(true) });

const FieldChoice = z.object({
  value: z.string().min(1).max(200),
  label: z.string().min(1).max(200),
  values: z.record(z.string().regex(/^[a-zA-Z][a-zA-Z0-9_]*$/), z.string()).default({}),
}).strict();
const Field = z.object({
  name: z.string().regex(/^[a-zA-Z][a-zA-Z0-9_]*$/),
  label: z.string(),
  secret: z.boolean().optional(),
  // A file field takes the text of a file the service issued, such as a JSON key.
  inputType: z.enum(['text', 'password', 'file']).optional(),
  required: z.boolean().optional(),
  placeholder: z.string().optional(),
  note: z.string().optional(),
  pattern: z.string().optional(),
  choices: z.array(FieldChoice).min(1).max(100).optional(),
  defaultValue: z.string().max(1000).optional(),
  when: z.object({ field: z.string(), values: z.array(z.string()).min(1) }).strict().optional(),
  visibility: z.enum(['application', 'connection']).optional(),
}).superRefine((field, context) => {
  const choices = field.choices ?? [];
  if (new Set(choices.map(choice => choice.value)).size !== choices.length)
    context.addIssue({ code: 'custom', path: ['choices'], message: 'Use a unique value for each choice.' });
});
const OutputMap = z.record(z.string().regex(/^[A-Z_][A-Z0-9_]*$/), z.string());
const CredentialOutputMap = z.record(z.string().regex(/^[A-Z_][A-Z0-9_]*$/), z.union([
  z.string(),
  z.array(z.union([z.string().max(8192), z.object({ pointer: z.string().max(1000) }).strict()])).min(1).max(32),
]));
const Scopes = z.object({
  values: z
    .array(z.object({ id: z.string(), name: z.string(), description: z.string().optional() }))
    .optional(),
  default: z.array(z.string()).default([]),
  required: z.array(z.string()).optional(),
  separator: z.string().default(' '),
  docs: z.url().optional(),
});
const UrlTemplate = z.string().min(1).max(4096);
const PointerList = z.union([z.string(), z.array(z.string()).min(1)]);
export const DEVICE_CODE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';
export const OAuthDefinition = z.object({
  browserTokenExchange: z.enum(['available', 'unavailable', 'unknown']).optional(),
  application: z.enum(['required', 'implicit']).default('required'),
  grantType: z.enum(['authorization_code', 'client_credentials', DEVICE_CODE_GRANT]).optional(),
  issuer: z.url().optional(),
  registrationUrl: z.url().optional(),
  authorizeUrl: UrlTemplate.optional(),
  deviceAuthorizationUrl: UrlTemplate.optional(),
  tokenUrl: UrlTemplate,
  // Account checks are no longer run. Saved connections keep the method they were created with, so it stays readable.
  identity: z
    .object({
      url: UrlTemplate.optional(),
      from: z.enum(['token', 'app']).optional(),
      method: z.enum(['GET', 'POST']).default('GET'),
      id: PointerList.default('/id'),
      name: PointerList.default('/name'),
      headers: z.record(z.string(), z.string()).default({}),
    })
    .optional(),
  clientAuth: z.enum(['body', 'basic', 'none']).default('body'),
  pkce: z.boolean().default(true),
  tokenFormat: z.enum(['form', 'json']).default('form'),
  okPointer: z.string().optional(),
  authorizeParams: z.record(z.string(), z.string()).default({}),
  tokenParams: z.record(z.string(), z.string()).default({}),
  defaults: z.record(z.string(), z.string()).default({}),
  scopes: Scopes.default({ default: [], separator: ' ' }),
  fields: z.array(Field).default([]),
  outputs: OutputMap.default({ ACCESS_TOKEN: '/accessToken' }),
  adapter: z.string().regex(/^[a-z][a-z0-9_-]{0,99}$/).optional(),
  keep: z.array(z.string()).default([]),
  hint: z.string().optional(),
}).refine(value => value.grantType === 'client_credentials' || value.grantType === DEVICE_CODE_GRANT || Boolean(value.authorizeUrl), {
  path: ['authorizeUrl'], message: 'An authorization code flow requires an authorization URL.',
}).refine(value => value.grantType !== DEVICE_CODE_GRANT || Boolean(value.deviceAuthorizationUrl), {
  path: ['deviceAuthorizationUrl'], message: 'A device flow requires a device authorization URL.',
});
export const TokenDefinition = z.object({
  fields: z.array(Field).min(1),
  outputs: CredentialOutputMap,
  resolver: z.literal('vultr-role').optional(),
  bindFields: z.boolean().optional(),
  constants: z.record(z.string().regex(/^[a-zA-Z][a-zA-Z0-9_]*$/), z.string()).optional(),
  // Outputs a command receives as a file, its environment variable naming the path, unless its input asks otherwise.
  files: z.array(z.string().regex(/^[A-Z_][A-Z0-9_]*$/)).max(32).optional(),
  // The account a pasted JSON document names, shown so the owner can tell which identity it holds.
  account: z.object({ field: z.string().regex(/^[a-zA-Z][a-zA-Z0-9_]*$/), pointer: z.string().max(1000) }).strict().optional(),
  // Account checks are no longer run. Saved connections keep the method they were created with, so it stays readable.
  identity: z.object({
    url: UrlTemplate,
    headers: z.record(z.string(), z.string()),
    id: PointerList,
    name: PointerList,
  }).strict().optional(),
  console: z.url().optional(),
  instructions: z.string().optional(),
  hint: z.string().optional(),
}).superRefine((value, context) => {
  if (value.files?.some(name => !Object.hasOwn(value.outputs, name)))
    context.addIssue({ code: 'custom', path: ['files'], message: 'Deliver only declared outputs as files.' });
  if (value.account && !value.fields.some(field => field.name === value.account!.field))
    context.addIssue({ code: 'custom', path: ['account'], message: 'Read the account from a declared field.' });
});
export const AuthKind = z.enum(['oauth', 'token', 'aws', 'ovh', 'approval']);
export type AuthKindName = z.infer<typeof AuthKind>;
export const AwsDefinition = z.object({ hint: z.string().optional() }).strict();
export const OvhDefinition = z.object({
  authorization: z.enum(['api_key', 'consumer_key']),
  apiBaseUrl: UrlTemplate,
  fields: z.array(Field).min(1),
  scopes: Scopes.default({ default: [], separator: '\n' }),
  outputs: OutputMap,
  hint: z.string().optional(),
}).strict();
const methodMetadata = {
  name: Name,
  docs: z.url().optional(),
  console: UrlTemplate.optional(),
  preparation: z.object({
    scopeSelection: z.enum(['optional', 'required', 'hidden']).default('optional'),
    instructions: z.array(z.union([z.string().max(2000), z.object({ ja: z.string().max(2000), en: z.string().max(2000) }).strict()])).max(10).default([]),
    docs: z.boolean().default(false),
  }).strict().optional(),
};
export const OAuthMethod = z
  .object({ ...methodMetadata, kind: z.literal('oauth'), config: OAuthDefinition })
  .strict();
export const TokenMethod = z
  .object({ ...methodMetadata, kind: z.literal('token'), config: TokenDefinition })
  .strict();
export const AwsMethod = z.object({ ...methodMetadata, kind: z.literal('aws'), config: AwsDefinition }).strict();
export const OvhMethod = z.object({ ...methodMetadata, kind: z.literal('ovh'), config: OvhDefinition }).strict();
export const ApprovalMethod = z.object({ ...methodMetadata, kind: z.literal('approval'), config: z.object({
  adapter: z.literal('runpod-flash'), fields: z.array(Field).default([]),
  scopes: Scopes.default({ default: [], separator: ' ' }), outputs: OutputMap,
  hint: z.string().optional(),
}).strict() }).strict();
export const MethodDefinition = z.discriminatedUnion('kind', [OAuthMethod, TokenMethod, AwsMethod, OvhMethod, ApprovalMethod]);
export type MethodDescription = z.infer<typeof MethodDefinition>;
const methodCatalogMetadata = {
  id: z.string().min(1),
  builtin: z.boolean(),
  availability: z.enum(['ready', 'app-required', 'unavailable']),
  defaultName: Name,
  registration: z.object({ kind: z.enum(['input', 'authorization']),
    device: z.enum(['browser', 'cli']), browserExchange: z.enum(['available', 'unavailable', 'unknown']),
    tokenAlternatives: z.array(z.string()) }).strict(),
};
export const CatalogMethod = z.discriminatedUnion('kind', [
  OAuthMethod.extend(methodCatalogMetadata),
  TokenMethod.extend(methodCatalogMetadata),
  AwsMethod.extend(methodCatalogMetadata),
  OvhMethod.extend(methodCatalogMetadata),
  ApprovalMethod.extend(methodCatalogMetadata),
]);
export type CatalogConnectionMethod = z.infer<typeof CatalogMethod>;
export const MethodKey = z.string().regex(/^[a-z][a-z0-9_-]{0,79}$/);
export const ServiceMetadata = z
  .object({
    name: Name,
    logo: z
      .string()
      .regex(/^[a-z0-9-]+$/)
      .optional(),
    api: z.url().optional(),
    docs: z.url().optional(),
    console: z.url().optional(),
    targets: z.array(z.object({
      id: MethodKey,
      name: Name,
      api: z.url().optional(),
      methods: z.array(MethodKey).min(1),
    }).strict()).max(32).optional(),
  })
  .strict();
export const ServiceDefinition = ServiceMetadata.extend({
  methods: z.record(MethodKey, z.string().min(1)),
}).strict();
export const ServiceInputDefinition = ServiceMetadata.extend({
  methods: z.record(MethodKey, z.union([z.string().min(1), MethodDefinition])),
}).strict();
export type ServiceDefinitionInput = z.infer<typeof ServiceInputDefinition>;
export type ServiceDescription = z.infer<typeof ServiceDefinition>;
export const CatalogEntry = ServiceMetadata.extend({
  id: z.string(),
  builtin: z.boolean(),
  methods: z.record(MethodKey, CatalogMethod),
});
export type CatalogService = z.infer<typeof CatalogEntry>;

// An input names its item by id, and which of its values to use when it has several. A connection names which of its
// outputs to use.
export const Source = z.object({ id: Id, output: z.string().min(1).max(100).optional() }).strict();
export type SourceReference = z.infer<typeof Source>;
export const validInputName = (name: string) => /^[A-Za-z_][A-Za-z0-9_]*$/.test(name) &&
  !/^(FOUNDATION_|LD_|DYLD_)|^(NODE_OPTIONS|BASH_ENV|ENV|PYTHONSTARTUP|GIT_CONFIG_COUNT|GIT_CONFIG_SYSTEM)$/u.test(name);
export const Input = z
  .object({
    name: z.string().regex(/^[A-Za-z_][A-Za-z0-9_]*$/),
    source: Source,
    // Without a format, a connection output its method delivers as a file is a file, and anything else is text.
    format: z.enum(['text', 'file', 'json']).optional(),
    pointer: z.string().optional(),
  })
  .strict();
export type InjectionInput = z.infer<typeof Input>;

const resourceBase = {
  id: Id,
  ownerId: Id,
  name: Name,
  createdAt: Time,
  updatedAt: Time,
  version: z.number().int().positive(),
  permissions: z.array(Action),
};
// A value of an item, under the name it is asked for by. A shown value is read with the item. A hidden one is sealed for
// those who may open the item, and the item says only how large it is.
export const ValueName = z.string().min(1).max(100).regex(/^(?!\s)(?![\s\S]*\s$)[^\u0000-\u001f\u007f]+$/u);
export const ItemValue = z.discriminatedUnion('hidden', [
  z.object({ name: ValueName, hidden: z.literal(false), text: z.string().max(16384) }).strict(),
  z.object({ name: ValueName, hidden: z.literal(true), bytes: z.number().int().nonnegative() }).strict(),
]);
export type ItemValueView = z.infer<typeof ItemValue>;
export const distinctNames = (values: Array<{ name: string }>) => new Set(values.map(value => value.name)).size === values.length;
export const ItemValues = z.array(ItemValue).min(1).max(32).refine(distinctNames, 'Give each value of an item its own name.');
const Fields = z.record(z.string().max(100), z.string().max(16384));
// How an item made through a method of a service stands with that service: the connection it holds. What is entered for
// a method keeps only the method's id beside the item's values; what Foundation obtains and renews at the service keeps
// its token state and carries its tokens as the one hidden value named "connection". Display names travel as labels.
export const EnteredConnectionMetadata = z.object({
  kind: z.literal('entered'),
  methodId: z.string().min(1).max(200),
}).strict();
export const ConnectionMetadata = z.object({
  kind: z.literal('managed'),
  methodId: z.string().min(1).max(200), methodKind: AuthKind.extract(['oauth', 'aws', 'ovh']),
  generation: Id, appId: Id.nullable(),
  accountId: z.string().max(2000).nullable(), accountVerified: z.boolean(),
  scopes: z.array(z.string().max(1000)).max(200), scopesStatus: z.enum(['unknown', 'requested', 'reported']),
  outputs: z.array(z.string().regex(/^[A-Za-z_][A-Za-z0-9_]*$/)).max(100), state: z.enum(['ready', 'reconnect']),
  fields: Fields.optional(),
  aws: AwsConnectionInfo.optional(),
}).strict();
export const ConnectionItemMetadata = z.discriminatedUnion('kind', [
  EnteredConnectionMetadata,
  ConnectionMetadata,
]);
// The application an item registers at a service, which connections of its method are authorized through.
export const ApplicationMetadata = z.object({ methodId: z.string().min(1).max(200),
  clientId: z.string().max(1000), generation: Id, fields: Fields.optional() }).strict();
// What is kept beside an item's sealed values, for anyone who sees the item: its values, and how it stands with a
// service — plain values, a connection to a service (entered fields or tokens Foundation obtains and renews), or an
// application registered at one. A managed connection keeps its tokens as the one hidden value named "connection", and
// an application its credentials as the one named "application".
export const connectionValue = 'connection', applicationValue = 'application';
export const ItemData = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('values'), values: ItemValues }).strict(),
  z.object({ kind: z.literal('connection'), values: ItemValues, connection: ConnectionItemMetadata }).strict(),
  z.object({ kind: z.literal('application'), values: ItemValues, application: ApplicationMetadata }).strict(),
]).superRefine((item, context) => {
  const sealed = item.kind === 'connection' && item.connection.kind === 'managed' ? connectionValue
    : item.kind === 'application' ? applicationValue : null;
  if (sealed && !(item.values.length === 1 && item.values[0]!.hidden && item.values[0]!.name === sealed))
    context.addIssue({ code: 'custom', path: ['values'], message: 'Keep what the service gave as the one hidden value named ' + sealed + '.' });
});
export type ItemMetadata = z.infer<typeof ItemData>;
const connectionViewBase = {
  methodId: z.string(),
  fields: z.record(z.string(), z.string()).default({}),
  settings: z.array(z.object({ name: z.string(), label: z.string(), value: z.string() })).default([]),
  methodName: z.string(),
  services: z.array(z.object({ id: z.string(), name: Name })).default([]),
  account: z.string(),
  outputs: z.array(z.string()),
};
export const EnteredConnectionView = z.object({
  ...connectionViewBase,
  kind: z.literal('entered'),
  methodKind: AuthKind.extract(['token', 'approval']),
});
export const ManagedConnectionView = z.object({
  ...connectionViewBase,
  kind: z.literal('managed'),
  methodKind: AuthKind.extract(['oauth', 'aws', 'ovh']),
  accountId: z.string().nullable().default(null),
  accountVerified: z.boolean().default(false),
  scopes: z.array(z.string()),
  scopesStatus: z.enum(['unknown', 'requested', 'reported']).default('unknown'),
  state: z.enum(['ready', 'reconnect', 'disconnecting', 'uncertain']),
  appId: Id.nullable(),
  generation: Id.optional(),
  aws: AwsConnectionInfo.optional(),
});
export const ConnectionViewData = z.discriminatedUnion('kind', [EnteredConnectionView, ManagedConnectionView]);
export const ItemResource = z.object({
  ...resourceBase,
  kind: z.literal('item'),
  // As its readers see it: a connection says what its method and settings are called and which services it reaches.
  data: z.discriminatedUnion('kind', [
    z.object({ kind: z.literal('values'), values: ItemValues }),
    z.object({ kind: z.literal('connection'), values: ItemValues, connection: ConnectionViewData }),
    z.object({ kind: z.literal('application'), values: ItemValues,
      application: z.object({ methodId: z.string(), clientId: z.string(),
        fields: z.record(z.string(), z.string()).default({}), generation: Id.optional() }) }),
  ]),
});
export const ServiceResource = z.object({
  ...resourceBase,
  kind: z.literal('service'),
  data: ServiceDefinition,
});
export const MethodResource = z.object({
  ...resourceBase,
  kind: z.literal('method'),
  data: MethodDefinition,
});
export const Resource = z.discriminatedUnion('kind', [
  ItemResource,
  ServiceResource,
  MethodResource,
]);
export type ResourceView = z.infer<typeof Resource>;
export type ItemView = z.infer<typeof ItemResource>;
// An item that holds a connection to a service, as its readers see it.
export type ConnectionView = ItemView & { data: Extract<ItemView['data'], { kind: 'connection' }> };
export const holdsConnection = (resource: ResourceView): resource is ConnectionView =>
  resource.kind === 'item' && resource.data.kind === 'connection';
export type ConnectionData = z.infer<typeof ConnectionViewData>;
// The connection an item holds, or the application it is, as its readers see it.
export const connectionOf = (resource: ResourceView | null | undefined) =>
  resource?.kind === 'item' && resource.data.kind === 'connection' ? resource.data.connection : undefined;
export const applicationOf = (resource: ResourceView | null | undefined) =>
  resource?.kind === 'item' && resource.data.kind === 'application' ? resource.data.application : undefined;
// What a list of items is narrowed to: those that hold a connection, or those that are applications.
export const ItemHolding = z.enum(['connection', 'application']);
// What an item is to a service: values kept on their own, a connection it holds to one, or an application registered at
// one. It is decided when the item is made.
export const itemStandings = ['values', ...ItemHolding.options] as const;
export const standingOf = (data: { kind: (typeof itemStandings)[number] }): (typeof itemStandings)[number] => data.kind;
export const NewResource = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('service'), name: Name, definition: ServiceInputDefinition }).strict(),
  z.object({ kind: z.literal('method'), name: Name, definition: MethodDefinition }).strict(),
]);
export const UpdateResource = z
  .object({
    version: z.number().int().positive(),
    name: Name.optional(),
    definition: z.union([ServiceInputDefinition, MethodDefinition]).optional(),
  })
  .strict();

export const Invocation = z.object({
  name: z.string().regex(/^[a-z][a-z0-9]*(?:\.[a-z][a-z0-9]*)+$/),
  input: JsonObject,
}).strict();
export const Operation = Invocation.extend({
  inputs: z.array(z.object({
    pointer: z.string(),
    label: z.string().min(1).max(100),
    secret: z.boolean().default(false),
    multiline: z.boolean().default(false),
    site: z.url().optional(),
  }).strict()).max(16).default([]),
});
export type RequestedOperation = z.infer<typeof Operation>;
// What an operation does, in the words shown to the one asked to approve it: Japanese and English.
export const OperationTitle = z.object({ ja: z.string(), en: z.string() }).strict();
export type OperationTitle = z.infer<typeof OperationTitle>;
const Named = z.object({ id: Id, name: Name });
// A change its requester has made its own side of, waiting on the side the request is sent to: something passed to a
// new owner. The requester makes it once that side agrees.
export const Proposal = z.object({ kind: z.literal('transfer'), item: Named, to: Named });
export const DeviceRequest = z.object({
  id: Id,
  name: Name,
  publicKey: PublicKey,
  state: z.enum(['pending', 'approving', 'approved']),
  principalId: Id.nullable(),
  createdAt: Time,
  expiresAt: Time,
});
export const AuditEntry = z.object({
  id: z.string(),
  actorId: Id.nullable(),
  action: z.string(),
  targetId: Id.nullable(),
  createdAt: Time,
  details: JsonObject,
});
export const Settings = z
  .object({ returnUrl: z.url().optional(), refreshUrl: z.url().optional() })
  .strict();
export const listOf = <T extends z.ZodType>(schema: T) =>
  z.object({ items: z.array(schema), next: z.string().nullable().default(null) });
export const IdParams = z.object({ id: Id });
export const PageQuery = z.object({
  limit: z.coerce.number().int().min(1).max(200).default(100),
  after: z.string().optional(),
});
// The lines onto an object or from a subject, of one relation or onto one type of object if asked.
export const RelationQuery = PageQuery.extend({
  object: Id.optional(),
  subject: Id.optional(),
  relation: RelationName.optional(),
  objectType: ObjectType.optional(),
}).refine((query) => Boolean(query.object) !== Boolean(query.subject), 'Choose the object or the subject of the lines.');
