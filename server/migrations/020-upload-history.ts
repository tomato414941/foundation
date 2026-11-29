import type { JsonValue } from '../../shared/contracts.js';
import type { Queryable } from '../database.js';
import type { Vault } from '../vault.js';

type Upload = { input: Record<string, JsonValue> };
type UploadRecord = { id: string; record: string; is_request: boolean };

export async function migrateUploadHistory(db: Queryable, vault: Vault) {
  await db.query(`DECLARE upload_history NO SCROLL CURSOR FOR
    SELECT id,record,false AS is_request FROM operations WHERE state='succeeded' AND name IN ('object.create','object.update')
    UNION ALL
    SELECT r.id,r.operation_record,true FROM requests r JOIN operations o ON o.request_id=r.id
      WHERE r.state='approved' AND o.name IN ('object.create','object.update')`);
  for (;;) {
    const { rows: [row] } = await db.query<UploadRecord>('FETCH NEXT FROM upload_history');
    if (!row) break;
    const context = (row.is_request ? 'request:' : 'operation:') + row.id;
    const snapshot = await vault.decrypt<Upload | { operation: Upload }>(row.record, context);
    const input = 'operation' in snapshot ? snapshot.operation.input : snapshot.input;
    if (!Object.hasOwn(input, 'bytes')) continue;
    delete input.bytes;
    const record = await vault.encrypt(snapshot, context);
    await db.query(row.is_request ? 'UPDATE requests SET operation_record=$2 WHERE id=$1' : 'UPDATE operations SET record=$2 WHERE id=$1',
      [row.id, record]);
  }
  await db.query('CLOSE upload_history');
}
