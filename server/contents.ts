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
    await this.client.send(new PutObjectCommand({ Bucket: this.name, Key: key, Body: body, ServerSideEncryption: 'AES256' }));
  }
  async get(key: string) {
    const value = await this.client.send(new GetObjectCommand({ Bucket: this.name, Key: key }));
    return new Uint8Array(await value.Body!.transformToByteArray());
  }
  async remove(keys: string[]) {
    for (let start = 0; start < keys.length; start += 1000) {
      const result = await this.client.send(new DeleteObjectsCommand({ Bucket: this.name,
        Delete: { Objects: keys.slice(start, start + 1000).map(key => ({ Key: key })), Quiet: true } }));
      if (result.Errors?.length) throw new Error('Some stored objects were not removed.');
    }
  }
}
interface ContentRow {
  id: string; creator_id: string; resource_id: string | null; segments: number; last_bytes: number; released_at: Date | null;
}
const fullSegment = segmentBytes + segmentOverhead;
export const segmentKey = (id: string, index: number) => 'contents/' + id + '/' + index;
// The plaintext a content holds: every segment but the last is full, and each carries its tag.
const plaintextBytes = (row: Pick<ContentRow, 'segments' | 'last_bytes'>) =>
  row.segments ? (row.segments - 1) * segmentBytes + row.last_bytes - segmentOverhead : 0;

// What a value kept apart from its item holds: content a device encrypted, put here one segment at a time, in order.
// It belongs to whoever put it until a save of theirs names it, and from then on to that item, read by whoever may open
// the item. One no value keeps any more is removed, and so is one put but never saved, once no request can still save it.
export class Contents {
  constructor(
    readonly resources: Resources,
    readonly store: Bucket,
    readonly capacity: number,
  ) {}
  private get db() { return this.resources.db; }
  // Storage is free up to a total that everyone who keeps values here shares: the hidden values of every item, and what
  // is put for values not saved yet.
  private async reserve(amount: number, connection: Queryable) {
    await connection.query('SELECT pg_advisory_xact_lock(736023746)');
    if (amount <= 0) return;
    const total = await this.db.one<{ bytes: string }>(
      `SELECT (SELECT coalesce(sum((value->>'bytes')::bigint),0) FROM resources, jsonb_array_elements(data->'values') value
         WHERE kind='item' AND value ? 'bytes')
       + (SELECT coalesce(sum(greatest(segments-1,0)::bigint*$1+last_bytes),0) FROM value_contents
         WHERE resource_id IS NULL AND released_at IS NULL) bytes`,
      [fullSegment], connection);
    if (Number(total?.bytes ?? 0) + amount > this.capacity)
      fail(409, 'storage_capacity', 'The available storage capacity has been reached.');
  }
  async create(actor: Actor) {
    await this.resources.authorization.active(actor);
    if (!this.store.enabled) fail(503, 'storage_unavailable', 'Storage is not configured.');
    const id = randomUUID();
    await this.db.pool.query('INSERT INTO value_contents(id,creator_id) VALUES($1,$2)', [id, actor.id]);
    return { id };
  }
  // A segment, put after those before it. The last one put may be put again, as when its answer was lost.
  async put(actor: Actor, id: string, index: number, body: Uint8Array) {
    await this.resources.authorization.active(actor);
    if (!this.store.enabled) fail(503, 'storage_unavailable', 'Storage is not configured.');
    if (body.byteLength < segmentOverhead || body.byteLength > fullSegment)
      fail(400, 'invalid_segment', 'Put a segment of up to ' + segmentBytes + ' bytes with its tag.');
    await this.db.transaction(async connection => {
      const row = await this.db.one<ContentRow>('SELECT * FROM value_contents WHERE id=$1 FOR UPDATE', [id], connection);
      if (!row || row.creator_id !== actor.id) fail(404, 'not_found', 'This content does not exist.');
      if (row.resource_id || row.released_at) fail(409, 'content_saved', 'This content is saved already. Put a new one.');
      const again = index === row.segments - 1;
      if (!again && index !== row.segments) fail(409, 'segment_order', 'Put the segments of a content in order.');
      if (!again && row.segments && row.last_bytes !== fullSegment)
        fail(409, 'segment_order', 'Only the last segment of a content may be shorter.');
      await this.reserve(body.byteLength - (again ? row.last_bytes : 0), connection);
      await this.store.put(segmentKey(id, index), body);
      await connection.query('UPDATE value_contents SET segments=$2,last_bytes=$3 WHERE id=$1',
        [id, again ? row.segments : row.segments + 1, body.byteLength]);
    });
  }
  async segment(actor: Actor, id: string, index: number) {
    await this.resources.authorization.active(actor);
    const row = await this.db.one<ContentRow>('SELECT * FROM value_contents WHERE id=$1', [id]);
    if (!row?.resource_id || index >= row.segments) fail(404, 'not_found', 'This content does not exist.');
    if (!await this.resources.authorization.can(actor, await this.resources.get(row.resource_id), 'reveal'))
      fail(403, 'forbidden', 'This identity may not open this item.');
    return this.store.get(segmentKey(id, index));
  }
  // The contents an item's values keep apart, as a save names them. One the item kept stays; a new one is one its writer
  // put, whole. Those it no longer names are released.
  async keep(actor: Actor, itemId: string, values: Array<{ id: string; segments: number; bytes: number }>, connection: Queryable) {
    for (const value of values) {
      const row = await this.db.one<ContentRow>('SELECT * FROM value_contents WHERE id=$1 FOR UPDATE', [value.id], connection);
      if (!row || row.resource_id !== itemId && (row.resource_id || row.released_at || row.creator_id !== actor.id))
        fail(400, 'invalid_content', 'Save the contents this identity put, or those the item keeps.');
      if (row.segments !== value.segments || segmentsFor(value.bytes) !== value.segments || plaintextBytes(row) !== value.bytes)
        fail(400, 'invalid_content', 'Put every segment of a content before saving its value.');
    }
    const ids = values.map(value => value.id);
    await connection.query('UPDATE value_contents SET resource_id=$1 WHERE id=ANY($2::uuid[])', [itemId, ids]);
    await connection.query('UPDATE value_contents SET resource_id=NULL WHERE resource_id=$1 AND NOT id=ANY($2::uuid[])', [itemId, ids]);
  }
  async collect() {
    if (!this.store.enabled) return;
    const rows = await this.db.all<{ id: string }>(
      `SELECT id FROM value_contents WHERE resource_id IS NULL
         AND (released_at IS NOT NULL OR created_at<now()-interval '25 hours') LIMIT 20`);
    for (const { id } of rows)
      await this.db.transaction(async connection => {
        const row = await this.db.one<ContentRow>('SELECT * FROM value_contents WHERE id=$1 AND resource_id IS NULL FOR UPDATE',
          [id], connection);
        if (!row) return;
        await this.store.remove(Array.from({ length: row.segments }, (_, index) => segmentKey(id, index)));
        await connection.query('DELETE FROM value_contents WHERE id=$1', [id]);
      });
  }
}
