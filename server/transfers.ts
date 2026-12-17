import { randomUUID } from 'node:crypto';
import type { z } from 'zod';
import type { Database, Queryable } from './database.js';
import { iso } from './database.js';
import type { Actor, Authorization } from './authorization.js';
import { principal } from './authorization.js';
import type { Principals } from './principals.js';
import type { Resources, ResourceRow } from './resources.js';
import type { Custody } from './custody.js';
import type { Relations } from './relations.js';
import type { Audit } from './audit.js';
import { fail, required } from './errors.js';
import { Id, TransferCreate, TransferView } from '../shared/contracts.js';
import type { TransferCreateInput, TransferKind, TransferRecordView, TransferState } from '../shared/contracts.js';
import * as P from '../shared/protocol.js';

const PENDING_TTL_MS = 24 * 60 * 60 * 1000;
const ACCEPTED_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_ACTIVE_PER_SENDER = 64;

interface TransferRow {
  id: string;
  kind: TransferKind;
  resource_id: string | null;
  principal_id: string | null;
  from_id: string;
  from_owner_id: string;
  to_id: string;
  state: TransferState;
  accepted_by: string | null;
  created_at: Date;
  expires_at: Date;
  accepted_at: Date | null;
  completed_at: Date | null;
  ended_at: Date | null;
}

// A cross-party transfer runs in two phases: the sender proposes (with zero ciphertext), the recipient accepts,
// and only then does the sender fetch the recipient's keys and seal + complete the transfer.
export class Transfers {
  constructor(
    readonly db: Database,
    readonly authorization: Authorization,
    readonly principals: Principals,
    readonly resources: Resources,
    readonly custody: Custody,
    readonly relations: Relations,
    readonly audit: Audit,
    readonly origin: string,
  ) {}

  private async row(id: string, connection: Queryable = this.db.pool) {
    return required(await this.db.one<TransferRow>('SELECT * FROM transfers WHERE id=$1', [Id.parse(id)], connection));
  }

  private async expire(row: TransferRow, connection: Queryable = this.db.pool): Promise<TransferRow> {
    if ((row.state !== 'pending' && row.state !== 'accepted') || row.expires_at.getTime() > Date.now()) return row;
    await connection.query(
      "UPDATE transfers SET state='expired',ended_at=now() WHERE id=$1 AND state IN ('pending','accepted')",
      [row.id],
    );
    return this.row(row.id, connection);
  }

  async expireAll() {
    await this.db.pool.query(
      "UPDATE transfers SET state='expired',ended_at=now() WHERE state IN ('pending','accepted') AND expires_at<=now()",
    );
  }

  private async visible(actor: Actor, row: TransferRow, connection: Queryable = this.db.pool) {
    if (actor.id === row.from_id || actor.id === row.accepted_by) return true;
    if (await this.authorization.holds(actor.id, principal(row.from_owner_id), 'stands', connection)) return true;
    if (await this.authorization.holds(actor.id, principal(row.to_id), 'stands', connection)) return true;
    return false;
  }

  private async target(row: TransferRow, connection: Queryable = this.db.pool) {
    if (row.kind === 'item') {
      const found = await this.db.one<{ id: string; name: string }>(
        'SELECT id,name FROM resources WHERE id=$1', [row.resource_id!], connection,
      );
      return found ?? { id: row.resource_id!, name: row.resource_id! };
    }
    const found = await this.principals.named(row.principal_id!, connection);
    return { id: found.id, name: found.name };
  }

  private async view(actor: Actor, row: TransferRow, connection: Queryable = this.db.pool): Promise<TransferRecordView> {
    const [target, from, fromOwner, to, standsTo, standsFromOwner] = await Promise.all([
      this.target(row, connection),
      this.principals.named(row.from_id, connection),
      this.principals.named(row.from_owner_id, connection),
      this.principals.named(row.to_id, connection),
      this.authorization.holds(actor.id, principal(row.to_id), 'stands', connection),
      this.authorization.holds(actor.id, principal(row.from_owner_id), 'stands', connection),
    ]);
    const active = row.state === 'pending' || row.state === 'accepted';
    return TransferView.parse({
      id: row.id,
      kind: row.kind,
      target,
      from: { id: from.id, name: from.name },
      fromOwner: { id: fromOwner.id, name: fromOwner.name },
      to: { id: to.id, name: to.name },
      state: row.state,
      createdAt: iso(row.created_at),
      expiresAt: iso(row.expires_at),
      acceptedAt: row.accepted_at ? iso(row.accepted_at) : null,
      completedAt: row.completed_at ? iso(row.completed_at) : null,
      endedAt: row.ended_at ? iso(row.ended_at) : null,
      url: this.origin + '/transfers/' + row.id,
      canAccept: row.state === 'pending' && standsTo,
      canDecline: active && standsTo,
      canCancel: active && (actor.id === row.from_id || standsFromOwner),
      canComplete: row.state === 'accepted' && actor.id === row.from_id,
    });
  }

  async propose(actor: Actor, body: TransferCreateInput): Promise<TransferRecordView> {
    const input = TransferCreate.parse(body);
    const created = await this.db.transaction(async connection => {
      await connection.query('SELECT pg_advisory_xact_lock(736023743)');
      await this.authorization.active(actor, connection);
      await this.principals.get(input.to, connection);
      await connection.query(
        "UPDATE transfers SET state='expired',ended_at=now() WHERE state IN ('pending','accepted') AND expires_at<=now() AND (from_id=$1 OR resource_id=$2 OR principal_id=$2)",
        [actor.id, input.targetId],
      );
      const active = await this.db.one<{ count: string }>(
        "SELECT count(*) FROM transfers WHERE from_id=$1 AND state IN ('pending','accepted')",
        [actor.id], connection,
      );
      if (Number(active?.count) >= MAX_ACTIVE_PER_SENDER)
        fail(429, 'transfer_limit', 'Finish or cancel an existing transfer before starting another.');

      let fromOwnerId: string;
      if (input.kind === 'item') {
        const item = await this.db.one<ResourceRow>(
          'SELECT * FROM resources WHERE id=$1 FOR UPDATE', [input.targetId], connection,
        );
        if (!item) fail(404, 'not_found', 'This item does not exist.');
        await this.authorization.requireResource(actor, item, 'transfer', connection);
        if (input.to === item.owner_id) fail(400, 'same_owner', 'This item already belongs to that principal.');
        if (await this.authorization.holds(actor.id, principal(input.to), 'stands', connection))
          fail(400, 'same_controller_transfer', 'Transfer directly to a principal you control.');
        const recipients = await this.custody.ownerRecipients(input.to, connection);
        await this.custody.checkTransferEligibility(item, input.to, recipients, connection, { crossParty: true });
        fromOwnerId = item.owner_id;
      } else {
        const target = await this.db.one<{ id: string; owner_id: string | null }>(
          'SELECT id,owner_id FROM principals WHERE id=$1 FOR UPDATE', [input.targetId], connection,
        );
        if (!target) fail(404, 'not_found', 'This principal does not exist.');
        await this.authorization.requirePrincipal(actor, target.id, 'transfer', connection);
        if (!target.owner_id) fail(400, 'invalid_target', 'This principal has no owner to transfer.');
        if (input.to === target.owner_id) fail(400, 'same_owner', 'This principal already belongs to that owner.');
        if (input.to === target.id) fail(400, 'invalid_target', 'Choose a different principal.');
        if (await this.authorization.holds(actor.id, principal(input.to), 'stands', connection))
          fail(400, 'same_controller_transfer', 'Transfer directly to a principal you control.');
        if (await this.authorization.holds(target.id, principal(input.to), 'stands', connection))
          fail(409, 'relation_cycle', 'This transfer would create an ownership cycle.');
        if (!await this.authorization.holds(input.to, principal(target.id), 'stands', connection))
          fail(409, 'member_required', 'The new owner must already be a member of this principal.');
        const plan = await this.principals.keySharing.plan(actor, target.id, input.to, connection);
        if (plan.items.some(item => !item.recipients.length))
          fail(409, 'encryption_key_required', 'The new owner needs an encryption key before receiving this principal.');
        fromOwnerId = target.owner_id;
      }

      const id = randomUUID();
      const expiresAt = new Date(Date.now() + PENDING_TTL_MS);
      let row: TransferRow;
      try {
        row = required(await this.db.one<TransferRow>(
          `INSERT INTO transfers(id,kind,resource_id,principal_id,from_id,from_owner_id,to_id,state,expires_at)
           VALUES($1,$2,$3,$4,$5,$6,$7,'pending',$8) RETURNING *`,
          [
            id,
            input.kind,
            input.kind === 'item' ? input.targetId : null,
            input.kind === 'principal' ? input.targetId : null,
            actor.id,
            fromOwnerId,
            input.to,
            expiresAt,
          ],
          connection,
        ));
      } catch (error) {
        if (typeof error === 'object' && error !== null && 'code' in error && error.code === '23505')
          fail(409, 'transfer_pending', 'A transfer is already in progress for this target.');
        throw error;
      }
      await this.audit.record(fromOwnerId, actor.id, 'transfer.propose', id,
        { kind: input.kind, targetId: input.targetId, to: input.to }, connection);
      return row;
    });
    return this.view(actor, created);
  }

  async get(actor: Actor, id: string): Promise<TransferRecordView> {
    await this.authorization.active(actor);
    const row = await this.expire(await this.row(id));
    if (!await this.visible(actor, row)) fail(404, 'not_found', 'This transfer does not exist.');
    return this.view(actor, row);
  }

  async list(actor: Actor, limit = 100, after?: string) {
    await this.authorization.active(actor);
    const stands = await this.authorization.find(actor.id, 'principal', 'stands');
    const rows = await this.db.all<TransferRow>(
      `SELECT * FROM transfers
       WHERE (from_id=$1 OR accepted_by=$1 OR from_owner_id=ANY($2::uuid[]) OR to_id=ANY($2::uuid[]))
         AND ($3::uuid IS NULL OR (created_at,id)<(SELECT created_at,id FROM transfers WHERE id=$3))
       ORDER BY created_at DESC,id DESC LIMIT $4`,
      [actor.id, stands, after ?? null, limit + 1],
    );
    const items = await Promise.all(rows.slice(0, limit).map(async row => this.view(actor, await this.expire(row))));
    return { items, next: rows.length > limit ? rows[limit - 1]!.id : null };
  }

  async accept(actor: Actor, id: string): Promise<TransferRecordView> {
    const updated = await this.db.transaction(async connection => {
      await connection.query('SELECT pg_advisory_xact_lock(736023743)');
      await this.authorization.active(actor, connection);
      const locked = await this.db.one<TransferRow>('SELECT * FROM transfers WHERE id=$1 FOR UPDATE', [Id.parse(id)], connection);
      if (!locked) fail(404, 'not_found', 'This transfer does not exist.');
      const row = await this.expire(locked, connection);
      if (!await this.visible(actor, row, connection)) fail(404, 'not_found', 'This transfer does not exist.');
      if (!await this.authorization.holds(actor.id, principal(row.to_id), 'stands', connection))
        fail(403, 'forbidden', 'Only the recipient principal can accept this transfer.');
      if (row.state !== 'pending') fail(409, 'transfer_ended', 'This transfer is no longer waiting for acceptance.');

      if (row.kind === 'item') {
        const item = await this.db.one<ResourceRow>('SELECT * FROM resources WHERE id=$1 FOR UPDATE', [row.resource_id!], connection);
        if (!item) fail(404, 'not_found', 'This item no longer exists.');
        if (item.owner_id !== row.from_owner_id) fail(409, 'changed', 'This item changed owner.');
        const recipients = await this.custody.ownerRecipients(row.to_id, connection);
        await this.custody.checkTransferEligibility(item, row.to_id, recipients, connection, { crossParty: true });
      } else {
        const target = await this.db.one<{ id: string; owner_id: string | null }>(
          'SELECT id,owner_id FROM principals WHERE id=$1 FOR UPDATE', [row.principal_id!], connection,
        );
        if (!target) fail(404, 'not_found', 'This principal no longer exists.');
        if (target.owner_id !== row.from_owner_id) fail(409, 'changed', 'This principal changed owner.');
        if (await this.authorization.holds(target.id, principal(row.to_id), 'stands', connection))
          fail(409, 'relation_cycle', 'This transfer would create an ownership cycle.');
        if (!await this.authorization.holds(row.to_id, principal(target.id), 'stands', connection))
          fail(409, 'member_required', 'The new owner must already be a member of this principal.');
      }

      const next = required(await this.db.one<TransferRow>(
        "UPDATE transfers SET state='accepted',accepted_by=$2,accepted_at=now(),expires_at=$3 WHERE id=$1 RETURNING *",
        [row.id, actor.id, new Date(Date.now() + ACCEPTED_TTL_MS)],
        connection,
      ));
      await this.audit.record(row.to_id, actor.id, 'transfer.accept', row.id,
        { kind: row.kind, targetId: row.resource_id ?? row.principal_id! }, connection);
      return next;
    });
    return this.view(actor, updated);
  }

  async decline(actor: Actor, id: string): Promise<TransferRecordView> {
    const updated = await this.db.transaction(async connection => {
      await connection.query('SELECT pg_advisory_xact_lock(736023743)');
      await this.authorization.active(actor, connection);
      const locked = await this.db.one<TransferRow>('SELECT * FROM transfers WHERE id=$1 FOR UPDATE', [Id.parse(id)], connection);
      if (!locked) fail(404, 'not_found', 'This transfer does not exist.');
      const row = await this.expire(locked, connection);
      if (!await this.visible(actor, row, connection)) fail(404, 'not_found', 'This transfer does not exist.');
      if (!await this.authorization.holds(actor.id, principal(row.to_id), 'stands', connection))
        fail(403, 'forbidden', 'Only the recipient principal can decline this transfer.');
      if (row.state !== 'pending' && row.state !== 'accepted')
        fail(409, 'transfer_ended', 'This transfer has already ended.');

      const next = required(await this.db.one<TransferRow>(
        "UPDATE transfers SET state='declined',ended_at=now() WHERE id=$1 RETURNING *",
        [row.id], connection,
      ));
      await this.audit.record(row.to_id, actor.id, 'transfer.decline', row.id,
        { kind: row.kind, targetId: row.resource_id ?? row.principal_id! }, connection);
      return next;
    });
    return this.view(actor, updated);
  }

  async cancel(actor: Actor, id: string): Promise<TransferRecordView> {
    const updated = await this.db.transaction(async connection => {
      await connection.query('SELECT pg_advisory_xact_lock(736023743)');
      await this.authorization.active(actor, connection);
      const locked = await this.db.one<TransferRow>('SELECT * FROM transfers WHERE id=$1 FOR UPDATE', [Id.parse(id)], connection);
      if (!locked) fail(404, 'not_found', 'This transfer does not exist.');
      const row = await this.expire(locked, connection);
      if (!await this.visible(actor, row, connection)) fail(404, 'not_found', 'This transfer does not exist.');
      if (actor.id !== row.from_id && !await this.authorization.holds(actor.id, principal(row.from_owner_id), 'stands', connection))
        fail(403, 'forbidden', 'Only the sender can cancel this transfer.');
      if (row.state !== 'pending' && row.state !== 'accepted')
        fail(409, 'transfer_ended', 'This transfer has already ended.');

      const next = required(await this.db.one<TransferRow>(
        "UPDATE transfers SET state='cancelled',ended_at=now() WHERE id=$1 RETURNING *",
        [row.id], connection,
      ));
      await this.audit.record(row.from_owner_id, actor.id, 'transfer.cancel', row.id,
        { kind: row.kind, targetId: row.resource_id ?? row.principal_id! }, connection);
      return next;
    });
    return this.view(actor, updated);
  }

  async recipients(actor: Actor, id: string): Promise<z.infer<typeof P.TransferRecipients>> {
    await this.authorization.active(actor);
    const row = await this.expire(await this.row(id));
    if (!await this.visible(actor, row)) fail(404, 'not_found', 'This transfer does not exist.');
    if (actor.id !== row.from_id) fail(403, 'forbidden', 'Only the principal that proposed this transfer can complete it.');
    if (row.state !== 'pending' && row.state !== 'accepted')
      fail(409, 'transfer_ended', 'This transfer has already ended.');
    if (row.state !== 'accepted') fail(409, 'transfer_not_accepted', 'This transfer must be accepted before fetching recipients.');

    if (row.kind === 'item') {
      const item = await this.resources.get(row.resource_id!);
      await this.authorization.requireResource(actor, item, 'transfer');
      if (item.owner_id !== row.from_owner_id) fail(409, 'changed', 'This item changed owner.');
      const recipients = await this.custody.ownerRecipients(row.to_id);
      if (!recipients.length)
        fail(409, 'encryption_key_required', 'The new owner needs an encryption key before receiving this item.');
      return { kind: 'item', recipients };
    }

    const target = await this.principals.get(row.principal_id!);
    await this.authorization.requirePrincipal(actor, target.id, 'transfer');
    if (target.owner_id !== row.from_owner_id) fail(409, 'changed', 'This principal changed owner.');
    if (!await this.authorization.holds(row.to_id, principal(target.id), 'stands'))
      fail(409, 'member_required', 'The new owner must already be a member of this principal.');
    const plan = await this.principals.keySharing.plan(actor, target.id, row.to_id);
    if (plan.items.some(item => !item.recipients.length))
      fail(409, 'encryption_key_required', 'The new owner needs an encryption key before receiving this principal.');
    return { kind: 'principal', items: plan.items };
  }

  async complete(actor: Actor, id: string, body: z.infer<typeof P.TransferComplete>): Promise<z.infer<typeof P.TransferCompleteResult>> {
    const input = P.TransferComplete.parse(body);
    const result = await this.db.transaction(async connection => {
      await connection.query('SELECT pg_advisory_xact_lock(736023743)');
      await this.authorization.active(actor, connection);
      const locked = await this.db.one<TransferRow>('SELECT * FROM transfers WHERE id=$1 FOR UPDATE', [Id.parse(id)], connection);
      if (!locked) fail(404, 'not_found', 'This transfer does not exist.');
      const row = await this.expire(locked, connection);
      if (!await this.visible(actor, row, connection)) fail(404, 'not_found', 'This transfer does not exist.');
      if (actor.id !== row.from_id) fail(403, 'forbidden', 'Only the principal that proposed this transfer can complete it.');
      if (row.state !== 'pending' && row.state !== 'accepted')
        fail(409, 'transfer_ended', 'This transfer has already ended.');
      if (row.state !== 'accepted') fail(409, 'transfer_not_accepted', 'This transfer must be accepted before completing it.');
      if (input.kind !== row.kind) fail(400, 'wrong_kind', 'Complete this transfer with matching content.');

      if (input.kind === 'item') {
        const item = await this.resources.get(row.resource_id!, connection);
        if (item.owner_id !== row.from_owner_id) fail(409, 'changed', 'This item changed owner.');
        const updatedItem = await this.custody.transfer(
          actor,
          row.to_id,
          { id: item.id, name: item.name, ownerId: row.to_id, version: input.version, content: input.content },
          { transaction: connection, transferId: row.id, acceptedBy: row.accepted_by ?? undefined },
        );
        const updatedTransfer = required(await this.db.one<TransferRow>(
          "UPDATE transfers SET state='completed',completed_at=now(),ended_at=now() WHERE id=$1 RETURNING *",
          [row.id], connection,
        ));
        return { transfer: updatedTransfer, item: updatedItem };
      }

      const target = await this.principals.get(row.principal_id!, connection);
      if (target.owner_id !== row.from_owner_id) fail(409, 'changed', 'This principal changed owner.');
      await this.relations.transfer(
        actor,
        target.id,
        row.to_id,
        input.contents,
        { transaction: connection, transferId: row.id, acceptedBy: row.accepted_by ?? undefined },
      );
      const updatedTransfer = required(await this.db.one<TransferRow>(
        "UPDATE transfers SET state='completed',completed_at=now(),ended_at=now() WHERE id=$1 RETURNING *",
        [row.id], connection,
      ));
      return { transfer: updatedTransfer, item: undefined };
    });

    return {
      transfer: await this.view(actor, result.transfer),
      ...(result.item ? { resource: await this.resources.view(actor, result.item) } : {}),
    };
  }
}
