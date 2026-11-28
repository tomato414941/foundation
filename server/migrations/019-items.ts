import type { JsonValue } from '../../shared/contracts.js';
import type { Queryable } from '../database.js';
import type { Vault } from '../vault.js';

type Json = Record<string, JsonValue>;
// A variable is an item with one hidden value, which keeps the name "value". What was sealed stays as it was sealed, now
// under that name; its size is read from what is sealed.
const hidden = [{ name: 'value', hidden: true }];
const savedItem = (input: Json) => {
  const { value: _value, ...kept } = input;
  return { ...kept, values: hidden };
};
const itemView = (result: JsonValue): JsonValue => result && typeof result === 'object' && !Array.isArray(result) &&
  result.kind === 'variable' && result.data && typeof result.data === 'object' && !Array.isArray(result.data)
  ? { ...result, kind: 'item', data: { values: [{ ...hidden[0]!, bytes: result.data.bytes ?? 0 }] } } : result;

export async function migrateItems(db: Queryable, vault: Vault) {
  await db.query('LOCK TABLE resources, resource_custody, requests, operations IN ACCESS EXCLUSIVE MODE');
  await db.query('ALTER TABLE resources DROP CONSTRAINT resources_kind_check');
  await db.query(`UPDATE resources r SET kind='item', data=jsonb_build_object('values', jsonb_build_array(jsonb_build_object(
      'name','value','hidden',true,'bytes',coalesce(
        (SELECT length(c.content->'sealed'->>'ciphertext')*3/4 FROM resource_custody c WHERE c.resource_id=r.id),
        (r.data->>'bytes')::bigint, 0))))
    WHERE r.kind='variable'`);
  await db.query(`ALTER TABLE resources ADD CONSTRAINT resources_kind_check
    CHECK (kind IN ('item','connection','service','method','app','object'))`);
  await db.query(`UPDATE resource_custody c SET content=jsonb_build_object('revision',c.content->'revision',
      'updatedAt',c.content->'updatedAt','metadata',r.data,
      'values',jsonb_build_array(jsonb_build_object('name','value','sealed',c.content->'sealed')))
    FROM resources r WHERE r.id=c.resource_id AND r.kind='item'`);
  // An operation that saved a variable saved an item with that one value, and a request that asks for one asks for that.
  const { rows: operations } = await db.query<{ id: string; record: string }>("SELECT id,record FROM operations WHERE name='variable.save'");
  for (const row of operations) {
    const context = 'operation:' + row.id, snapshot = await vault.decrypt<{ input: Json; result: JsonValue }>(row.record, context);
    await db.query("UPDATE operations SET name='item.save',record=$2 WHERE id=$1", [row.id,
      await vault.encrypt({ ...snapshot, input: savedItem(snapshot.input), result: itemView(snapshot.result) }, context)]);
  }
  await db.query('DECLARE kept_requests NO SCROLL CURSOR FOR SELECT id,operation_record FROM requests');
  for (;;) {
    const { rows } = await db.query<{ id: string; operation_record: string }>('FETCH 100 FROM kept_requests');
    if (!rows.length) break;
    for (const row of rows) {
      const context = 'request:' + row.id;
      const snapshot = await vault.decrypt<{ operation: { name: string; input: Json; inputs?: Array<{ pointer: string }> } }>(
        row.operation_record, context);
      if (snapshot.operation.name !== 'variable.save') continue;
      const operation = { ...snapshot.operation, name: 'item.save', input: savedItem(snapshot.operation.input),
        inputs: (snapshot.operation.inputs ?? []).filter(field => field.pointer !== '/value') };
      await db.query('UPDATE requests SET operation_record=$2 WHERE id=$1', [row.id, await vault.encrypt({ ...snapshot, operation }, context)]);
    }
  }
  await db.query('CLOSE kept_requests');
}
