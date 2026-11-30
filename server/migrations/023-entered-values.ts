import type { JsonValue } from '../../shared/contracts.js';
import type { Queryable } from '../database.js';
import type { Vault } from '../vault.js';

// What is entered for a method is kept as the values of its item, and no longer as one sealed document. Only a device
// of its holder opens such a document to keep it as values, so nothing is changed here: this goes on once no item, and
// no change waiting to be made, keeps one.
type View = Record<string, JsonValue>;
const isView = (value: JsonValue | undefined): value is View => !!value && typeof value === 'object' && !Array.isArray(value);
const document = (input: JsonValue | undefined) => {
  const metadata = isView(input) && isView(input.content) ? input.content.metadata : undefined;
  return isView(metadata) && isView(metadata.connection) && ['token', 'approval'].includes(String(metadata.connection.methodKind));
};
const entered = (data: string) => `${data}->'connection'->>'methodKind' IN ('token','approval')`;

export async function migrateEnteredValues(db: Queryable, vault: Vault) {
  await db.query('LOCK TABLE resources, resource_custody, requests, operations IN ACCESS EXCLUSIVE MODE');
  const { rows: [kept] } = await db.query<{ items: number }>(`SELECT count(*)::int items FROM resources r
    LEFT JOIN resource_custody c ON c.resource_id=r.id WHERE ${entered('r.data')} OR ${entered("c.content->'metadata'")}`);
  if (kept!.items) throw new Error(kept!.items + ' items still keep what was entered for a method as one document. ' +
    'A device of each holder keeps it as values first.');
  const waiting: string[] = [];
  const requests = await db.query<{ id: string; operation_record: string }>("SELECT id,operation_record FROM requests WHERE state='pending'");
  for (const row of requests.rows) {
    const { operation } = await vault.decrypt<{ operation: { input: JsonValue } }>(row.operation_record, 'request:' + row.id);
    if (document(operation.input)) waiting.push('request ' + row.id);
  }
  const operations = await db.query<{ id: string; record: string }>(
    "SELECT id,record FROM operations WHERE state IN ('stopped','in_progress','uncertain')");
  for (const row of operations.rows) {
    const { input } = await vault.decrypt<{ input: JsonValue }>(row.record, 'operation:' + row.id);
    if (document(input)) waiting.push('operation ' + row.id);
  }
  if (waiting.length) throw new Error('These still carry what was entered for a method as one document: ' + waiting.join(', ') +
    '. Each is finished or withdrawn first.');
}
