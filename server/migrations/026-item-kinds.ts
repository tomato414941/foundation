import type { JsonValue } from '../../shared/contracts.js';
import type { Queryable } from '../database.js';
import type { Vault } from '../vault.js';

type View = Record<string, JsonValue>;
const isView = (value: JsonValue | undefined): value is View => !!value && typeof value === 'object' && !Array.isArray(value);

// Stored ItemData: values, entered/managed connection, or application, discriminated by kind.
const itemMetadataSql = (column: string) => `CASE
  WHEN ${column} ? 'connection' THEN jsonb_build_object(
    'kind', 'connection',
    'values', ${column}->'values',
    'connection', (${column}->'connection') || '{"kind":"managed"}'::jsonb
  )
  WHEN ${column} ? 'method' THEN jsonb_build_object(
    'kind', 'connection',
    'values', ${column}->'values',
    'connection', jsonb_build_object('kind', 'entered', 'methodId', ${column}->'method')
  )
  WHEN ${column} ? 'application' THEN jsonb_build_object(
    'kind', 'application',
    'values', ${column}->'values',
    'application', ${column}->'application'
  )
  ELSE jsonb_build_object('kind', 'values', 'values', ${column}->'values')
END`;

function itemMetadata(metadata: JsonValue): JsonValue {
  if (!isView(metadata) || typeof metadata.kind === 'string' || !Array.isArray(metadata.values)) return metadata;
  if (isView(metadata.connection))
    return { kind: 'connection', values: metadata.values, connection: { ...metadata.connection, kind: 'managed' } };
  if (typeof metadata.method === 'string')
    return { kind: 'connection', values: metadata.values, connection: { kind: 'entered', methodId: metadata.method } };
  if (isView(metadata.application))
    return { kind: 'application', values: metadata.values, application: metadata.application };
  return { kind: 'values', values: metadata.values };
}

function contentInput(input: View): View {
  if (!isView(input.content) || input.content.metadata === undefined) return input;
  const next = itemMetadata(input.content.metadata);
  if (next === input.content.metadata) return input;
  return { ...input, content: { ...input.content, metadata: next } };
}

function operationResult(result: JsonValue): JsonValue {
  if (!isView(result)) return result;
  if (result.kind === 'item' && isView(result.data) && typeof result.data.kind !== 'string' && Array.isArray(result.data.values)) {
    const data = result.data, values = result.data.values;
    if (isView(data.application))
      return { ...result, data: { kind: 'application', values, application: data.application } };
    if (typeof data.method === 'string') {
      const held = isView(data.connection) ? data.connection : null;
      return {
        ...result,
        data: {
          kind: 'connection',
          values,
          connection: {
            kind: 'entered',
            methodId: data.method,
            methodKind: held?.methodKind === 'approval' ? 'approval' : 'token',
            methodName: typeof held?.methodName === 'string' ? held.methodName : '',
            services: Array.isArray(held?.services) ? held.services : [],
            account: typeof held?.account === 'string' ? held.account : '',
            outputs: Array.isArray(held?.outputs) ? held.outputs : [],
            fields: isView(held?.fields) ? held.fields : {},
            settings: Array.isArray(held?.settings) ? held.settings : [],
          },
        },
      };
    }
    if (isView(data.connection))
      return { ...result, data: { kind: 'connection', values, connection: { ...data.connection, kind: 'managed' } } };
    return { ...result, data: { kind: 'values', values } };
  }
  if (result.kind === 'connected' && isView(result.metadata) && typeof result.metadata.kind !== 'string') {
    const kind = 'state' in result.metadata ? 'managed' : 'entered';
    return { ...result, metadata: { ...result.metadata, kind } };
  }
  return result;
}

export async function migrateItemKinds(db: Queryable, vault: Vault) {
  await db.query('LOCK TABLE resources, resource_custody, connection_operations, requests, operations IN ACCESS EXCLUSIVE MODE');
  await db.query('DROP INDEX IF EXISTS resources_name');
  await db.query(`UPDATE resources SET data=${itemMetadataSql('data')} WHERE kind='item' AND NOT (data ? 'kind')`);
  await db.query(`UPDATE resource_custody SET content=jsonb_set(content,'{metadata}',${itemMetadataSql("content->'metadata'")})
    WHERE NOT (content->'metadata' ? 'kind')`);
  await db.query(`UPDATE connection_operations SET result=jsonb_set(result,'{metadata}',${itemMetadataSql("result->'metadata'")})
    WHERE result IS NOT NULL AND NOT (result->'metadata' ? 'kind')`);
  await db.query(`CREATE UNIQUE INDEX resources_name ON resources(owner_id,kind,name,(kind='item' AND data->>'kind'='application'))
    WHERE NOT (kind='item' AND data->>'kind'='connection')`);
  await db.query('DECLARE item_kind_operations NO SCROLL CURSOR FOR SELECT id,name,record FROM operations');
  for (;;) {
    const { rows } = await db.query<{ id: string; name: string; record: string }>('FETCH 100 FROM item_kind_operations');
    if (!rows.length) break;
    for (const row of rows) {
      const context = 'operation:' + row.id;
      const snapshot = await vault.decrypt<{ input: View; result: JsonValue }>(row.record, context);
      const input = row.name === 'resource.transfer' || row.name === 'custody.write' ? contentInput(snapshot.input) : snapshot.input;
      const result = operationResult(snapshot.result);
      if (input !== snapshot.input || result !== snapshot.result)
        await db.query('UPDATE operations SET record=$2 WHERE id=$1', [row.id, await vault.encrypt({ ...snapshot, input, result }, context)]);
    }
  }
  await db.query('CLOSE item_kind_operations');
  await db.query('DECLARE item_kind_requests NO SCROLL CURSOR FOR SELECT id,operation_record FROM requests');
  for (;;) {
    const { rows } = await db.query<{ id: string; operation_record: string }>('FETCH 100 FROM item_kind_requests');
    if (!rows.length) break;
    for (const row of rows) {
      const context = 'request:' + row.id;
      const snapshot = await vault.decrypt<{ operation: { name: string; input: View } }>(row.operation_record, context);
      if (snapshot.operation.name !== 'resource.transfer' && snapshot.operation.name !== 'custody.write') continue;
      const input = contentInput(snapshot.operation.input);
      if (input !== snapshot.operation.input) {
        const operation = { ...snapshot.operation, input };
        await db.query('UPDATE requests SET operation_record=$2 WHERE id=$1', [row.id, await vault.encrypt({ ...snapshot, operation }, context)]);
      }
    }
  }
  await db.query('CLOSE item_kind_requests');
}
