import type { JsonValue } from '../../shared/contracts.js';
import type { Queryable } from '../database.js';
import type { Vault } from '../vault.js';

// A connection and an application are items. What was sealed of each stays as it was sealed, now as the item's one hidden
// value, named "connection" or "application"; what was kept beside it is kept under that name beside the item's values.
const part = "CASE r.kind WHEN 'connection' THEN 'connection' ELSE 'application' END";
const size = (sealed: string) => `length(${sealed}->>'ciphertext')*3/4`;
const values = (name: string, bytes: string) =>
  `jsonb_build_array(jsonb_build_object('name',${name},'hidden',true,'bytes',${bytes}))`;
// What is sealed as one document, as an item that seals it under a name.
const sealedItem = (content: string, name: string) => `jsonb_build_object('revision',${content}->'revision',
  'updatedAt',${content}->'updatedAt',
  'metadata',jsonb_build_object('values',${values(name, size(content + "->'sealed'"))},${name},${content}->'metadata'),
  'values',jsonb_build_array(jsonb_build_object('name',${name},'sealed',${content}->'sealed')))`;

type View = Record<string, JsonValue>;
const isView = (value: JsonValue | undefined): value is View => !!value && typeof value === 'object' && !Array.isArray(value);
// A connection or an application as an operation showed it when it finished, as the item it is now.
const itemView = (result: JsonValue, sizes: Map<string, number>): JsonValue => {
  if (!isView(result) || !isView(result.data) || (result.kind !== 'connection' && result.kind !== 'app')) return result;
  const name = result.kind === 'connection' ? 'connection' : 'application';
  return { ...result, kind: 'item', data: { [name]: result.data,
    values: [{ name, hidden: true, bytes: sizes.get(String(result.id)) ?? 0 }] } };
};

function transferInput(input: View): View {
  if (!isView(input.content)) return input;
  const { metadata, sealed, ...content } = input.content;
  if (!isView(metadata) || !isView(sealed) || typeof sealed.ciphertext !== 'string') return input;
  const name = typeof metadata.methodKind === 'string' ? 'connection' : typeof metadata.clientId === 'string' ? 'application' : null;
  if (!name) return input;
  const bytes = Math.floor(sealed.ciphertext.length * 3 / 4);
  return { ...input, content: { ...content, metadata: { [name]: metadata, values: [{ name, hidden: true, bytes }] },
    values: [{ name, sealed }] } };
}

export async function migrateOneKind(db: Queryable, vault: Vault) {
  await db.query('LOCK TABLE resources, resource_custody, connection_operations, requests, operations IN ACCESS EXCLUSIVE MODE');
  await db.query(`UPDATE resource_custody c SET content=${sealedItem('c.content', part)}
    FROM resources r WHERE r.id=c.resource_id AND r.kind IN ('connection','app')`);
  // A token update that finished keeps what it sealed, in the form the connection is kept in now.
  await db.query(`UPDATE connection_operations o SET result=${sealedItem('o.result', "'connection'")} WHERE o.result ? 'sealed'`);
  await db.query('ALTER TABLE resources DROP CONSTRAINT resources_kind_check');
  await db.query('DROP INDEX resources_name');
  await db.query(`UPDATE resources r SET kind='item',data=jsonb_build_object(${part},r.data,'values',${values(part,
    `coalesce((SELECT (c.content->'metadata'->'values'->0->>'bytes')::bigint FROM resource_custody c WHERE c.resource_id=r.id),0)`)})
    WHERE r.kind IN ('connection','app')`);
  await db.query(`ALTER TABLE resources ADD CONSTRAINT resources_kind_check CHECK (kind IN ('item','service','method','object'))`);
  // Applications and other items can share a name. Connections can share names with one another.
  await db.query(`CREATE UNIQUE INDEX resources_name ON resources(owner_id,kind,name,(kind='item' AND data ? 'application'))
    WHERE NOT data ? 'connection'`);
  const sizes = new Map((await db.query<{ id: string; bytes: string }>(
    `SELECT id,(data->'values'->0->>'bytes') bytes FROM resources WHERE kind='item' AND (data ? 'connection' OR data ? 'application')`))
    .rows.map(row => [row.id, Number(row.bytes)]));
  await db.query('DECLARE kept_operations NO SCROLL CURSOR FOR SELECT id,name,record FROM operations');
  for (;;) {
    const { rows } = await db.query<{ id: string; name: string; record: string }>('FETCH 100 FROM kept_operations');
    if (!rows.length) break;
    for (const row of rows) {
      const context = 'operation:' + row.id, snapshot = await vault.decrypt<{ input: View; result: JsonValue }>(row.record, context);
      const input = row.name === 'resource.transfer' ? transferInput(snapshot.input) : snapshot.input;
      const result = itemView(snapshot.result, sizes);
      if (input !== snapshot.input || result !== snapshot.result)
        await db.query('UPDATE operations SET record=$2 WHERE id=$1', [row.id, await vault.encrypt({ ...snapshot, input, result }, context)]);
    }
  }
  await db.query('CLOSE kept_operations');
  await db.query('DECLARE kept_requests NO SCROLL CURSOR FOR SELECT id,operation_record FROM requests');
  for (;;) {
    const { rows } = await db.query<{ id: string; operation_record: string }>('FETCH 100 FROM kept_requests');
    if (!rows.length) break;
    for (const row of rows) {
      const context = 'request:' + row.id;
      const snapshot = await vault.decrypt<{ operation: { name: string; input: View } }>(row.operation_record, context);
      if (snapshot.operation.name !== 'resource.transfer') continue;
      const input = transferInput(snapshot.operation.input);
      if (input !== snapshot.operation.input) {
        const operation = { ...snapshot.operation, input };
        await db.query('UPDATE requests SET operation_record=$2 WHERE id=$1', [row.id, await vault.encrypt({ ...snapshot, operation }, context)]);
      }
    }
  }
  await db.query('CLOSE kept_requests');
}
