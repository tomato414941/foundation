import { randomUUID } from 'node:crypto';
import { DeleteObjectsCommand, GetObjectCommand, PutObjectCommand, S3Client } from '@aws-sdk/client-s3';
import type { Resources } from './resources.js';
import type { Actor } from './authorization.js';
import type { Queryable } from './database.js';
import type { Configuration } from './config.js';
import { segmentBytes, segmentOverhead } from '../shared/encryption.js';
import { segmentsFor } from '../shared/custody.js';
import { fail } from './errors.js';

// The bucket Foundation keeps what it stores outside its database in, under the keys it names. A device encrypts each
// segment of a value before it puts it, so the bucket, like Foundation, holds only what it cannot read.
export interface Bucket {
  readonly enabled: boolean;
  put(key: string, body: Uint8Array): Promise<void>;
  get(key: string): Promise<Uint8Array>;
  remove(keys: string[]): Promise<void>;
}
export class S3Bucket implements Bucket {
  readonly client: S3Client;
  readonly enabled: boolean;
  constructor(readonly config: Configuration) {
    this.client = new S3Client({ region: config.AWS_REGION });
    this.enabled = Boolean(config.FOUNDATION_BUCKET);
  }
  private get name() {
    if (!this.enabled) fail(503, 'storage_unavailable', 'Storage is not configured.');
    return this.config.FOUNDATION_BUCKET;
  }
  async put(key: string, body: Uint8Array) {
    await this.client.send(new PutObjectCommand({ Bucket: this.name, Key: key, Body: body, ServerSideEncryption: 'AES256' }),
      { abortSignal: AbortSignal.timeout(30_000) });
  }
  async get(key: string) {
    const value = await this.client.send(new GetObjectCommand({ Bucket: this.name, Key: key }));
    return new Uint8Array(await value.Body!.transformToByteArray());
  }
  async remove(keys: string[]) {
    for (let start = 0; start < keys.length; start += 1000) {
      const result = await this.client.send(new DeleteObjectsCommand({ Bucket: this.name,
        Delete: { Objects: keys.slice(start, start + 1000).map(key => ({ Key: key })), Quiet: true } }),
        { abortSignal: AbortSignal.timeout(30_000) });
      if (result.Errors?.length) throw new Error('Some stored objects were not removed.');
    }
  }
}
interface ContentRow {
  id: string; creator_id: string; resource_id: string | null; segments: number; last_bytes: number; released_at: Date | null;
  replaces_id: string | null; expired: boolean;
}
const fullSegment = segmentBytes + segmentOverhead;
export const segmentKey = (id: string, index: number) => 'contents/' + id + '/' + index;
const plaintextBytes = (row: Pick<ContentRow, 'segments' | 'last_bytes'>) =>
  row.segments ? (row.segments - 1) * segmentBytes + row.last_bytes - segmentOverhead : 0;
const pending = 'resource_id IS NULL AND released_at IS NULL';
const expired = "created_at <= now() - interval '25 hours'";
type Limits = Pick<Configuration, 'FOUNDATION_INCLUDED_STORAGE_BYTES' | 'FOUNDATION_PENDING_CONTENT_COUNT' |
  'FOUNDATION_PENDING_CONTENT_BYTES'>;

// What a value kept apart from its item holds: content a device encrypted, put here one segment at a time, in order.
// It belongs to whoever put it until a save of theirs names it, and from then on to that item, read by whoever may open
// the item. One no value keeps any more is removed, and so is one put but never saved, once no request can still save it.
export class Contents {
  constructor(
    readonly resources: Resources,
    readonly store: Bucket,
    readonly limits: Limits,
  ) {}
  private get db() { return this.resources.db; }
  private async lockQuota(connection: Queryable) {
    await connection.query('SELECT pg_advisory_xact_lock(736023746)');
  }
  // A pending replacement is charged for growth beyond its old value. The creator's allowance counts all its bytes.
  private async usage(connection: Queryable, creatorId: string | null = null) {
    const total = await this.db.one<{ shared: string; personal: string }>(
      `WITH pending AS (
         SELECT c.creator_id, greatest(c.segments-1,0)::bigint*$1 + greatest(c.last_bytes-$2,0) + coalesce(s.growth,0) bytes,
                coalesce(greatest(old.segments-1,0)::bigint*$1 + greatest(old.last_bytes-$2,0),0) credit
         FROM value_contents c
         LEFT JOIN value_content_segments s ON s.content_id=c.id AND s.state='writing'
         LEFT JOIN value_contents old ON old.id=c.replaces_id AND old.resource_id IS NOT NULL
         WHERE c.resource_id IS NULL AND c.released_at IS NULL
       )
       SELECT (SELECT coalesce(sum((value->>'bytes')::bigint),0) FROM resources, jsonb_array_elements(data->'values') value
               WHERE kind='item' AND value ? 'bytes') + coalesce(sum(greatest(bytes-credit,0)),0) shared,
              coalesce(sum(bytes) FILTER (WHERE creator_id=$3),0) personal FROM pending`,
      [segmentBytes, segmentOverhead, creatorId], connection);
    return { shared: Number(total?.shared ?? 0), personal: Number(total?.personal ?? 0) };
  }
  async create(actor: Actor, replaces?: string) {
    await this.resources.authorization.active(actor);
    if (!this.store.enabled) fail(503, 'storage_unavailable', 'Storage is not configured.');
    const id = randomUUID();
    await this.db.transaction(async connection => {
      await this.lockQuota(connection);
      const usage = await this.db.one<{ count: number }>(
        `SELECT count(*)::int count FROM value_contents WHERE creator_id=$1 AND ${pending}`, [actor.id], connection);
      if ((usage?.count ?? 0) >= this.limits.FOUNDATION_PENDING_CONTENT_COUNT)
        fail(409, 'pending_content_limit', 'Finish or cancel one of your pending uploads before starting another.');
      if (replaces) {
        const old = await this.db.one<{ resource_id: string }>(
          'SELECT resource_id FROM value_contents WHERE id=$1 AND resource_id IS NOT NULL', [replaces], connection);
        if (!old || !await this.resources.authorization.can(actor, await this.resources.get(old.resource_id, connection), 'update', connection))
          fail(404, 'not_found', 'This content does not exist.');
        if (await this.db.one(`SELECT 1 FROM value_contents WHERE replaces_id=$1 AND ${pending}`, [replaces], connection))
          fail(409, 'replacement_pending', 'An upload is already replacing this value. Finish or cancel it first.');
      }
      await connection.query('INSERT INTO value_contents(id,creator_id,replaces_id) VALUES($1,$2,$3)', [id, actor.id, replaces ?? null]);
    });
    return { id };
  }
  async cancel(actor: Actor, id: string) {
    await this.resources.authorization.active(actor);
    await this.db.transaction(async connection => {
      const row = await this.lockContent(id, connection);
      if (!row || row.creator_id !== actor.id) fail(404, 'not_found', 'This content does not exist.');
      if (row.resource_id) fail(409, 'content_saved', 'This content is saved already.');
      await connection.query(`UPDATE value_contents SET released_at=now() WHERE id=$1 AND ${pending}`, [id]);
    });
  }
  private lockContent(id: string, connection: Queryable) {
    return this.db.one<ContentRow>(`SELECT *, ${expired} AS expired FROM value_contents WHERE id=$1 FOR UPDATE`, [id], connection);
  }
  // The attempt was recorded before sending a PUT. A late answer may arrive after collection has removed its old record.
  private async discard(key: string, index: number, wrote: boolean) {
    await this.db.pool.query(
      `INSERT INTO value_content_segments(key, segment_index, state) VALUES($1,$2,'discarded')
       ON CONFLICT (key) DO UPDATE SET state='discarded', growth=0,
         retry_at=CASE WHEN $3 THEN clock_timestamp() ELSE greatest(value_content_segments.retry_at, clock_timestamp()) END
       WHERE value_content_segments.state<>'stored'`, [key, index, wrote]);
  }
  // A segment, put after those before it. The last one put may be put again, as when its answer was lost.
  async put(actor: Actor, id: string, index: number, body: Uint8Array) {
    await this.resources.authorization.active(actor);
    if (!this.store.enabled) fail(503, 'storage_unavailable', 'Storage is not configured.');
    if (body.byteLength < segmentOverhead || body.byteLength > fullSegment)
      fail(400, 'invalid_segment', 'Put a segment of up to ' + segmentBytes + ' bytes with its tag.');
    const key = segmentKey(id, index) + '/' + randomUUID();
    await this.db.transaction(async connection => {
      await this.lockQuota(connection);
      const row = await this.lockContent(id, connection);
      if (!row || row.creator_id !== actor.id) fail(404, 'not_found', 'This content does not exist.');
      if (row.resource_id || row.released_at || row.expired) fail(409, 'content_saved', 'This upload has ended. Start a new one.');
      if (await this.db.one("SELECT 1 FROM value_content_segments WHERE content_id=$1 AND state='writing'", [id], connection))
        fail(409, 'content_busy', 'Wait for the current segment upload before trying again.');
      const again = index === row.segments - 1;
      if (!again && index !== row.segments) fail(409, 'segment_order', 'Put the segments of a content in order.');
      if (!again && row.segments && row.last_bytes !== fullSegment)
        fail(409, 'segment_order', 'Only the last segment of a content may be shorter.');
      const before = plaintextBytes(row), after = index * segmentBytes + body.byteLength - segmentOverhead;
      const growth = Math.max(0, after - before);
      await connection.query(`INSERT INTO value_content_segments(key,content_id,segment_index,state,growth,retry_at)
        VALUES($1,$2,$3,'writing',$4,now()+interval '10 minutes')`, [key, id, index, growth]);
      if (growth > 0) {
        const usage = await this.usage(connection, actor.id);
        if (usage.personal > this.limits.FOUNDATION_PENDING_CONTENT_BYTES)
          fail(409, 'pending_content_capacity', 'Finish or cancel one of your pending uploads to free space.');
        const replaced = row.replaces_id && await this.db.one<Pick<ContentRow, 'segments' | 'last_bytes'>>(
          'SELECT segments,last_bytes FROM value_contents WHERE id=$1 AND resource_id IS NOT NULL', [row.replaces_id], connection);
        if ((!replaced || after > plaintextBytes(replaced)) && usage.shared > this.limits.FOUNDATION_INCLUDED_STORAGE_BYTES)
          fail(409, 'storage_capacity', 'The available storage capacity has been reached.');
      }
    });
    let wrote = false;
    try {
      await this.store.put(key, body);
      wrote = true;
      const saved = await this.db.transaction(async connection => {
        const row = await this.lockContent(id, connection);
        if (!row || row.resource_id || row.released_at || row.expired) return false;
        const attempt = await this.db.one("SELECT 1 FROM value_content_segments WHERE key=$1 AND state='writing' FOR UPDATE", [key], connection);
        if (!attempt) return false;
        await connection.query(`UPDATE value_content_segments SET state='discarded',retry_at=now()
          WHERE content_id=$1 AND segment_index=$2 AND state='stored'`, [id, index]);
        await connection.query("UPDATE value_content_segments SET state='stored',growth=0,retry_at=now() WHERE key=$1", [key]);
        await connection.query('UPDATE value_contents SET segments=$2,last_bytes=$3 WHERE id=$1', [id, index + 1, body.byteLength]);
        return true;
      });
      if (!saved) fail(409, 'content_saved', 'This upload has ended. Start a new one.');
    } catch (error) {
      await this.discard(key, index, wrote).catch(() => {});
      throw error;
    }
  }
  async segment(actor: Actor, id: string, index: number) {
    await this.resources.authorization.active(actor);
    const row = await this.db.one<{ resource_id: string; key: string }>(
      `SELECT c.resource_id,s.key FROM value_contents c JOIN value_content_segments s ON s.content_id=c.id
       WHERE c.id=$1 AND c.resource_id IS NOT NULL AND s.segment_index=$2 AND s.state='stored'`, [id, index]);
    if (!row) fail(404, 'not_found', 'This content does not exist.');
    if (!await this.resources.authorization.can(actor, await this.resources.get(row.resource_id), 'reveal'))
      fail(403, 'forbidden', 'This identity may not open this item.');
    return this.store.get(row.key);
  }
  // The contents an item's values keep apart, as a save names them. One the item kept stays; a new one is one its writer
  // put, whole. Those it no longer names are released.
  async keep(actor: Actor, itemId: string, values: Array<{ id: string; segments: number; bytes: number }>, connection: Queryable) {
    const ids = values.map(value => value.id);
    for (const value of values) {
      const row = await this.lockContent(value.id, connection);
      if (!row || row.resource_id !== itemId && (row.resource_id || row.released_at || row.expired || row.creator_id !== actor.id))
        fail(400, 'invalid_content', 'Save the contents this identity put, or those the item keeps.');
      if (await this.db.one("SELECT 1 FROM value_content_segments WHERE content_id=$1 AND state='writing'", [row.id], connection))
        fail(409, 'content_busy', 'Wait for the current segment upload before saving.');
      if (row.resource_id === null && row.replaces_id && (ids.includes(row.replaces_id) || !await this.db.one(
        'SELECT 1 FROM value_contents WHERE id=$1 AND resource_id=$2', [row.replaces_id, itemId], connection)))
        fail(400, 'invalid_content', 'Save this upload as a replacement for the content it was reserved for.');
      if (row.segments !== value.segments || segmentsFor(value.bytes) !== value.segments || plaintextBytes(row) !== value.bytes)
        fail(400, 'invalid_content', 'Put every segment of a content before saving its value.');
    }
    await connection.query(`UPDATE value_contents SET released_at=now() WHERE ${pending} AND NOT id=ANY($2::uuid[])
      AND replaces_id IN (SELECT id FROM value_contents WHERE resource_id=$1 AND NOT id=ANY($2::uuid[]))`, [itemId, ids]);
    await connection.query('UPDATE value_contents SET resource_id=$1 WHERE id=ANY($2::uuid[])', [itemId, ids]);
    await connection.query('UPDATE value_contents SET resource_id=NULL WHERE resource_id=$1 AND NOT id=ANY($2::uuid[])', [itemId, ids]);
  }
  async releaseReplacements(itemId: string, connection: Queryable) {
    await connection.query(
      `UPDATE value_contents SET released_at=now() WHERE ${pending}
       AND replaces_id IN (SELECT id FROM value_contents WHERE resource_id=$1)`,
      [itemId],
    );
  }
  async collect() {
    if (!this.store.enabled) return;
    await this.db.pool.query(`WITH expired AS (SELECT id FROM value_contents WHERE ${pending} AND ${expired}
      ORDER BY created_at LIMIT 20 FOR UPDATE SKIP LOCKED)
      UPDATE value_contents SET released_at=now() FROM expired WHERE value_contents.id=expired.id`);
    const claims = await this.db.all<{ key: string; retry_at: string }>(`WITH due AS (
      SELECT s.key FROM value_content_segments s LEFT JOIN value_contents c ON c.id=s.content_id
      WHERE s.retry_at<=now() AND (s.state<>'stored' OR c.released_at IS NOT NULL)
      ORDER BY s.retry_at LIMIT 1000 FOR UPDATE OF s SKIP LOCKED
    ) UPDATE value_content_segments s SET state='discarded',growth=0,retry_at=clock_timestamp()+interval '5 minutes'
      FROM due WHERE s.key=due.key RETURNING s.key,s.retry_at::text`);
    if (claims.length) {
      const keys = claims.map(row => row.key), retries = claims.map(row => row.retry_at);
      const matching = 's.key=claim.key AND s.retry_at=claim.retry_at';
      try {
        await this.store.remove(keys);
      } catch (error) {
        await this.db.pool.query(`UPDATE value_content_segments s SET retry_at=clock_timestamp()
          FROM unnest($1::text[],$2::timestamptz[]) claim(key,retry_at) WHERE ${matching}`, [keys, retries]);
        throw error;
      }
      await this.db.pool.query(`DELETE FROM value_content_segments s
        USING unnest($1::text[],$2::timestamptz[]) claim(key,retry_at) WHERE ${matching}`, [keys, retries]);
    }
    await this.db.pool.query(`DELETE FROM value_contents c WHERE c.released_at IS NOT NULL
      AND NOT EXISTS (SELECT 1 FROM value_content_segments s WHERE s.content_id=c.id)`);
  }
}
