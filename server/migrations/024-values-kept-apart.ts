import type { JsonValue, PublicEncryptionKey } from '../../shared/contracts.js';
import { contentLimit, sealValues, segmentsFor } from '../../shared/custody.js';
import { base64url, encryptSegment, newContentKey, segmentBytes } from '../../shared/encryption.js';
import type { Authorization } from '../authorization.js';
import type { Bucket } from '../contents.js';
import { segmentKey } from '../contents.js';
import type { Queryable } from '../database.js';
import type { Vault } from '../vault.js';

// A file is a value of an item, sealed on the devices that may open it like every other value; one larger than an item
// carries is kept apart from it in segments. The files Foundation kept readable become items here: each is sealed for
// whoever may open the item it becomes, and its readable copy is removed once the change is made.
export async function migrateValuesKeptApart(db: Queryable, vault: Vault, { bucket, authorization }:
  { bucket: Bucket; authorization: Authorization }) {
  await db.query('LOCK TABLE resources, relations, requests, operations IN ACCESS EXCLUSIVE MODE');
  await db.query(`CREATE TABLE value_contents (
    id uuid PRIMARY KEY,
    creator_id uuid NOT NULL,
    resource_id uuid REFERENCES resources(id) ON DELETE SET NULL,
    segments integer NOT NULL DEFAULT 0 CHECK (segments >= 0),
    last_bytes integer NOT NULL DEFAULT 0 CHECK (last_bytes >= 0),
    released_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now())`);
  await db.query('CREATE INDEX value_contents_resource ON value_contents(resource_id) WHERE resource_id IS NOT NULL');
  await db.query('CREATE INDEX value_contents_unkept ON value_contents(created_at) WHERE resource_id IS NULL');
  await db.query(`CREATE FUNCTION release_content() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      IF OLD.resource_id IS NOT NULL AND NEW.resource_id IS NULL THEN
        NEW.released_at := now();
      END IF;
      RETURN NEW;
    END $$`);
  await db.query('CREATE TRIGGER value_contents_released BEFORE UPDATE ON value_contents FOR EACH ROW EXECUTE FUNCTION release_content()');

  // A request to save or link a file that no one answered can no longer be made.
  const pending = await db.query<{ id: string; operation_record: string }>("SELECT id,operation_record FROM requests WHERE state='pending'");
  for (const row of pending.rows) {
    const { operation } = await vault.decrypt<{ operation: { name: string } }>(row.operation_record, 'request:' + row.id);
    if (operation.name.startsWith('object.'))
      await db.query("UPDATE requests SET state='expired',answered_at=now() WHERE id=$1", [row.id]);
  }
  await db.query("DELETE FROM operations WHERE name LIKE 'object.%'");

  // Whoever used a file opens the item it becomes; an item has no other lines than those who see, open and change it.
  const files = "(SELECT id FROM resources WHERE kind='object')";
  await db.query(`UPDATE relations SET relation='revealer' WHERE relation='user' AND resource_id IN ${files}`);
  await db.query(`DELETE FROM relations WHERE relation NOT IN ('reader','revealer','editor') AND resource_id IN ${files}`);
  const rows = await db.query<{ id: string; owner_id: string; name: string; private_data: string }>(
    "SELECT id,owner_id,name,private_data FROM resources WHERE kind='object' ORDER BY id");
  const readable: string[] = [];
  for (const file of rows.rows) {
    const bytes = await bucket.get('objects/' + file.private_data);
    let name = file.name;
    for (let copy = 2; (await db.query(`SELECT 1 FROM resources WHERE owner_id=$1 AND kind='item' AND name=$2
      AND NOT (data ? 'connection' OR data ? 'method' OR data ? 'application')`, [file.owner_id, name])).rowCount; copy++)
      name = file.name.slice(0, 190) + ' (' + copy + ')';
    const data: Record<string, JsonValue> = { values: [{ name: 'value', hidden: true, bytes: bytes.byteLength }] };
    await db.query(`UPDATE resources SET kind='item',name=$2,data=$3,version=version+1,updated_at=now() WHERE id=$1`,
      [file.id, name, JSON.stringify(data)]);
    const holders = await authorization.holders({ id: file.id, owner_id: file.owner_id, kind: 'item' }, 'reveal', db);
    const recipients = (await db.query<{ public_key: PublicEncryptionKey }>(
      'SELECT public_key FROM principals WHERE id=ANY($1::uuid[]) AND public_key IS NOT NULL ORDER BY id', [holders]))
      .rows.map(row => ({ publicKey: row.public_key }));
    if (!recipients.length) throw new Error('No one with a key may open the file ' + file.id + ', so it cannot be sealed.');
    let content;
    if (bytes.byteLength <= contentLimit) content = await sealValues([{ name: 'value', bytes }], recipients, 1, data);
    else {
      const key = await newContentKey(), iv = crypto.getRandomValues(new Uint8Array(12));
      const id = crypto.randomUUID(), segments = segmentsFor(bytes.byteLength);
      let last = 0;
      for (let index = 0; index < segments; index++) {
        const segment = await encryptSegment(key, iv, index, index === segments - 1,
          bytes.subarray(index * segmentBytes, (index + 1) * segmentBytes));
        await bucket.put(segmentKey(id, index), segment);
        last = segment.byteLength;
      }
      await db.query('INSERT INTO value_contents(id,creator_id,resource_id,segments,last_bytes) VALUES($1,$2,$3,$4,$5)',
        [id, file.owner_id, file.id, segments, last]);
      content = await sealValues([{ name: 'value', key, sealed: { iv: base64url(iv), content: { id, segments } } }], recipients, 1, data);
    }
    await db.query('INSERT INTO resource_custody(resource_id,content) VALUES($1,$2)', [file.id, JSON.stringify(content)]);
  }
  for (const { id } of (await db.query<{ id: string }>('SELECT id FROM object_blobs')).rows) readable.push('objects/' + id);
  await db.query('DROP TABLE object_blobs');
  await db.query('ALTER TABLE resources DROP CONSTRAINT resources_kind_check');
  await db.query("ALTER TABLE resources ADD CONSTRAINT resources_kind_check CHECK (kind IN ('item','service','method'))");
  await db.query('ALTER TABLE resources DROP COLUMN private_data');
  // The readable copies go once the files are sealed.
  return async () => {
    if (readable.length) await bucket.remove(readable);
  };
}
