import type { Actor } from './authorization.js';
import type { Context } from './context.js';
import { serviceMethod } from './resources.js';
import type { ResourceRow } from './resources.js';
import { fail } from './errors.js';

export class Accounts {
  constructor(readonly context: Context) {}
  async *export(actor: Actor, id: string) {
    const c = this.context;
    await c.authorization.requirePrincipal(actor, id, 'export');
    yield JSON.stringify({
      format: 'foundation',
      version: 9,
      exportedAt: new Date().toISOString(),
      principal: await c.principals.view(actor, await c.principals.get(id)),
    }) + '\n';
    let after: string | null = null;
    for (;;) {
      const rows: ResourceRow[] = await c.db.all<ResourceRow>(
        'SELECT * FROM resources WHERE owner_id=$1 AND ($2::uuid IS NULL OR id>$2) ORDER BY id LIMIT 50',
        [id, after],
      );
      for (const row of rows) {
        const entry: Record<string, unknown> = {
          type: 'resource',
          resource: await c.resources.view(actor, row),
        };
        if (row.kind === 'item') {
          const content = await c.db.one<{ content: unknown }>('SELECT content FROM resource_custody WHERE resource_id=$1', [row.id]);
          if (content) entry.custody = content.content;
        }
        yield JSON.stringify(entry) + '\n';
      }
      if (rows.length < 50) break;
      after = rows.at(-1)!.id;
    }
    yield JSON.stringify({
      type: 'relations',
      items: await c.db.all(
        `SELECT subject_id "subjectId",relation,coalesce(principal_id,resource_id) "objectId" FROM relations
        WHERE subject_id=$1 OR principal_id=$1 OR resource_id IN (SELECT id FROM resources WHERE owner_id=$1)`,
        [id],
      ),
    }) + '\n';
    after = null;
    for (;;) {
      const rows: Array<{ id: string }> = await c.db.all('SELECT id FROM requests WHERE owner_id=$1 AND ($2::uuid IS NULL OR id>$2) ORDER BY id LIMIT 50', [id, after]);
      for (const row of rows) yield JSON.stringify({ type: 'request', request: await c.requests.get(actor, row.id) }) + '\n';
      if (rows.length < 50) break;
      after = rows.at(-1)!.id;
    }
    after = null;
    for (;;) {
      const rows: Array<{ id: string }> = await c.db.all('SELECT id FROM operations WHERE owner_id=$1 AND ($2::uuid IS NULL OR id>$2) ORDER BY id LIMIT 50', [id, after]);
      for (const row of rows) yield JSON.stringify({ type: 'operation', operation: await c.operations.get(actor, row.id) }) + '\n';
      if (rows.length < 50) break;
      after = rows.at(-1)!.id;
    }
    await c.audit.record(id, actor.id, 'principal.export', id);
  }
  async remove(actor: Actor, id: string) {
    const c = this.context;
    await c.authorization.active(actor);
    if (actor.id !== id) await c.authorization.requirePrincipal(actor, id, 'delete');
    const children = await c.db.one('SELECT 1 FROM principals WHERE owner_id=$1 LIMIT 1', [id]);
    if (children) fail(409, 'owned_principals', 'Transfer or delete owned principals first.');
    const rows = await c.db.all<ResourceRow>('SELECT * FROM resources WHERE owner_id=$1', [id]);
    if (rows.some((row) => serviceMethod(row)))
      fail(409, 'connections_active', 'Disconnect services before deleting this principal.');
    // What the items' values keep apart from them is released with them, and removed afterwards.
    await c.db.transaction(async (connection) => {
      await connection.query(
        'DELETE FROM resource_references WHERE resource_id IN (SELECT id FROM resources WHERE owner_id=$1)',
        [id],
      );
      // What it did with others stays in their history, and what still waits there for it ends: the operations it was
      // to make stop, what it asked for is withdrawn, and what it was asked ends unanswered. The requests it kept to
      // itself go with it, while those another principal sent or answered stay, with the operations they made.
      await connection.query(
        "UPDATE operations SET state='cancelled',updated_at=now(),revision=revision+1 WHERE state IN ('stopped','in_progress') AND actor_id=$1",
        [id],
      );
      await connection.query(
        "UPDATE requests SET state=CASE WHEN from_id=$1 THEN 'withdrawn' ELSE 'expired' END,answered_at=now() WHERE state='pending' AND (from_id=$1 OR to_id=$1)",
        [id],
      );
      const shared = 'SELECT id FROM requests WHERE from_id<>$1 OR answered_by<>$1';
      await connection.query(`UPDATE operations SET owner_id=NULL WHERE owner_id=$1 AND request_id IN (${shared})`, [id]);
      await connection.query(`UPDATE requests SET owner_id=NULL WHERE owner_id=$1 AND id IN (${shared})`, [id]);
      await connection.query(
        'DELETE FROM requests WHERE owner_id IS NULL AND from_id=$1 AND (answered_by IS NULL OR answered_by=$1)',
        [id],
      );
      await connection.query('DELETE FROM operations WHERE owner_id IS NULL AND request_id IS NULL AND actor_id=$1', [id]);
      await connection.query('DELETE FROM principals WHERE id=$1', [id]);
    });
  }
}
