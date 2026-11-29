import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import type { Database, Queryable } from './database.js';
import { iso } from './database.js';
import type { Authorization, Actor, ResourceIdentity } from './authorization.js';
import { principal } from './authorization.js';
import type { Audit } from './audit.js';
import type { Principals } from './principals.js';
import { ItemValues, Resource, Name, ResourceKind } from '../shared/contracts.js';
import type {
  ResourceKindName,
  ResourceView,
  ActionName,
  JsonValue,
  MethodDescription,
  PublicEncryptionKey,
} from '../shared/contracts.js';
import { accountValue, connectionSettings, keepsFields } from '../shared/connections.js';
import { connectionMethod } from '../shared/connection-methods.js';
import { fail, required } from './errors.js';

export interface ResourceRow extends ResourceIdentity {
  name: string;
  data: Record<string, JsonValue>;
  private_data: string | null;
  version: number;
  created_at: Date;
  updated_at: Date;
}
// The connection an item holds or the application it is, as Foundation keeps it beside the item.
const part = (data: Record<string, JsonValue>, name: 'connection' | 'application') => {
  const value = data[name];
  return value && typeof value === 'object' && !Array.isArray(value) ? value : null;
};
export const connectionOf = (row: Pick<ResourceRow, 'kind' | 'data'>) => row.kind === 'item' ? part(row.data, 'connection') : null;
export const applicationOf = (row: Pick<ResourceRow, 'kind' | 'data'>) => row.kind === 'item' ? part(row.data, 'application') : null;
// The method an item's values are used with, when they were entered for one.
export const methodOf = (row: Pick<ResourceRow, 'kind' | 'data'>) =>
  row.kind === 'item' && typeof row.data.method === 'string' ? row.data.method : null;
// The method an item reaches its service through: the one its values were entered for, or the one its connection uses.
export const serviceMethod = (row: Pick<ResourceRow, 'kind' | 'data'>) => {
  const held = connectionOf(row)?.methodId;
  return methodOf(row) ?? (typeof held === 'string' ? held : null);
};
export class Resources {
  readonly ownership = new Map<ResourceKindName, (row: ResourceRow) => Record<string, JsonValue>>();
  connectionServices?: (actor: Actor, methodId: string) => Promise<Array<{ id: string; name: string }>>;
  connectionMethod?: (methodId: string, connection?: Queryable) => Promise<MethodDescription | null>;
  constructor(
    readonly db: Database,
    readonly authorization: Authorization,
    readonly audit: Audit,
    readonly principals: Principals,
  ) {}
  async get(id: string, connection: Queryable = this.db.pool): Promise<ResourceRow> {
    return required(await this.db.one<ResourceRow>('SELECT * FROM resources WHERE id=$1', [id], connection));
  }
  async find(ownerId: string, kind: ResourceKindName, name: string): Promise<ResourceRow | undefined> {
    return this.db.one<ResourceRow>('SELECT * FROM resources WHERE owner_id=$1 AND kind=$2 AND name=$3', [
      ownerId,
      kind,
      name,
    ]);
  }
  async insert(
    ownerId: string,
    kind: ResourceKindName,
    name: string,
    data: Record<string, JsonValue>,
    options: { id?: string; privateData?: string; references?: string[] } = {},
    connection: Queryable = this.db.pool,
  ) {
    const id = options.id ?? randomUUID();
    const row = required(
      await this.db.one<ResourceRow>(
        'INSERT INTO resources(id,owner_id,kind,name,data,private_data) VALUES($1,$2,$3,$4,$5,$6) RETURNING *',
        [
          id,
          ownerId,
          kind,
          Name.parse(name),
          JSON.stringify(data),
          options.privateData ?? null,
        ],
        connection,
      ),
    );
    if (options.references) await this.references(id, options.references, connection);
    return row;
  }
  async references(id: string, references: string[], connection: Queryable = this.db.pool) {
    await connection.query('DELETE FROM resource_references WHERE resource_id=$1', [id]);
    for (const referenced of new Set(references))
      await connection.query('INSERT INTO resource_references(resource_id,referenced_id) VALUES($1,$2)', [
        id,
        referenced,
      ]);
  }
  async update(
    row: ResourceRow,
    changes: {
      name?: string;
      data?: Record<string, JsonValue>;
      privateData?: string;
    },
    connection: Queryable = this.db.pool,
  ) {
    const result = await this.db.one<ResourceRow>(
      `UPDATE resources SET name=$3,data=$4,private_data=$5,version=version+1,updated_at=now()
      WHERE id=$1 AND version=$2 RETURNING *`,
      [
        row.id,
        row.version,
        changes.name ?? row.name,
        JSON.stringify(changes.data ?? row.data),
        changes.privateData ?? row.private_data,
      ],
      connection,
    );
    if (!result) fail(409, 'changed', 'This item changed. Reload it before saving.');
    return result;
  }
  async changeOwner(row: ResourceRow, ownerId: string, connection: Queryable, name = row.name) {
    const data = row.owner_id === ownerId ? row.data : this.ownership.get(row.kind)?.(row) ?? row.data;
    const changed = await this.db.one<ResourceRow>(
      `UPDATE resources SET owner_id=$3,name=$4,data=$5,version=version+1,updated_at=now()
       WHERE id=$1 AND version=$2 RETURNING *`,
      [row.id, row.version, ownerId, Name.parse(name), JSON.stringify(data)], connection);
    if (!changed) fail(409, 'changed', 'Reload this item before changing its owner.');
    return changed;
  }
  async view(actor: Actor, row: ResourceRow, permissions?: ActionName[]): Promise<ResourceView> {
    permissions ??= await this.authorization.actions(actor, row);
    const connection = connectionOf(row) ?? await this.entered(row);
    const data =
      row.kind === 'service' || row.kind === 'method'
          ? { ...row.data, name: row.name }
          : connection
            ? await (async () => {
                // What the method and the settings are called is read from the method, where these labels are kept.
                const method = await this.connectionMethod?.(String(connection.methodId)) ?? null;
                const fields = z.record(z.string(), z.string()).catch({}).parse(connection.fields);
                return { ...row.data, connection: { ...connection, methodName: method?.name ?? '',
                  settings: method ? connectionSettings(method, fields) : [],
                  services: (await this.connectionServices?.(actor, String(connection.methodId))) ?? [] } };
              })()
            : row.data;
    return Resource.parse({
      id: row.id,
      ownerId: row.owner_id,
      kind: row.kind,
      name: row.name,
      data,
      version: row.version,
      createdAt: iso(row.created_at),
      updatedAt: iso(row.updated_at),
      permissions,
    });
  }
  // What the readers of an item whose values were entered for a method see of its connection, read from the method and
  // from the values the item shows: nothing of it is kept beside the item but the method's id.
  private async entered(row: ResourceRow): Promise<Record<string, JsonValue> | null> {
    const methodId = methodOf(row);
    if (!methodId) return null;
    const method = await this.connectionMethod?.(methodId) ?? null;
    const shown = new Map(ItemValues.catch([]).parse(row.data.values).flatMap(value => value.hidden ? [] : [[value.name, value.text] as const]));
    const fields = method && keepsFields(method) ? Object.fromEntries(method.config.fields
      .flatMap(field => field.secret === false && shown.get(field.name) ? [[field.name, shown.get(field.name)!]] : [])) : {};
    return { methodId, methodKind: method?.kind ?? 'token', account: shown.get(accountValue) ?? '', accountId: null, accountVerified: false,
      scopes: [], scopesStatus: 'unknown', outputs: method ? connectionMethod(method).outputs : [], state: 'ready', appId: null,
      ...(Object.keys(fields).length ? { fields } : {}) };
  }
  async list(
    actor: Actor,
    ownerId: string,
    input: { kind?: ResourceKindName; holding?: 'connection' | 'application'; query?: string; limit?: number; after?: string;
      includeOwned?: boolean } = {},
  ) {
    await this.authorization.requirePrincipal(actor, ownerId, 'read');
    const limit = input.limit ?? 100;
    const rows = await this.db.all<ResourceRow>(
      `WITH RECURSIVE owners(id) AS (
        SELECT $1::uuid
        UNION
        SELECT p.id FROM principals p JOIN owners o ON p.owner_id=o.id WHERE $6::boolean
      )
      SELECT * FROM resources WHERE owner_id IN (SELECT id FROM owners) AND ($2::text IS NULL OR kind=$2)
      AND ($3::text IS NULL OR name ILIKE '%' || replace(replace(replace($3,'\\','\\\\'),'%','\\%'),'_','\\_') || '%')
      AND ($4::uuid IS NULL OR id>$4)
      AND ($7::text IS NULL OR kind='item' AND (data ? $7 OR $7='connection' AND data ? 'method')) ORDER BY id LIMIT $5`,
      [ownerId, input.kind ?? null, input.query || null, input.after ?? null, limit + 1, input.includeOwned ?? false,
        input.holding ?? null],
    );
    const selected = rows.slice(0, limit),
      permissions = await this.authorization.permissions(actor, selected);
    const readable = selected.filter((row) => permissions.get(row.id)?.includes('read'));
    return {
      items: await Promise.all(readable.map((row) => this.view(actor, row, permissions.get(row.id) as ActionName[]))),
      next: rows.length > limit ? selected.at(-1)!.id : null,
    };
  }
  // What others hold that the actor was let read: not what belongs to a principal it acts as or for.
  async shared(actor: Actor) {
    const readable = (
      await Promise.all(ResourceKind.options.map((kind) => this.authorization.find(actor.id, kind, 'read')))
    ).flat();
    const rows = await this.db.all<ResourceRow>(
      'SELECT * FROM resources WHERE id=ANY($1::uuid[]) AND NOT owner_id=ANY($2::uuid[]) ORDER BY name,id',
      [readable, await this.authorization.find(actor.id, 'principal', 'use')],
    );
    const permissions = await this.authorization.permissions(actor, rows);
    return {
      items: await Promise.all(rows.map((row) => this.view(actor, row, permissions.get(row.id) as ActionName[]))),
      next: null,
    };
  }
  // Whoever acts as the owner or is its delegate, with a key to seal for: those who use what it holds open it.
  async recipients(ownerId: string, connection: Queryable = this.db.pool) {
    const rows = await this.db.all<{ id: string; name: string; public_key: PublicEncryptionKey }>(
      'SELECT id,name,public_key FROM principals WHERE id=ANY($1::uuid[]) AND public_key IS NOT NULL ORDER BY id',
      [await this.authorization.holders(principal(ownerId), 'use', connection)], connection);
    return rows.map((row) => ({ id: row.id, name: row.name, publicKey: row.public_key }));
  }
  async rename(actor: Actor, row: ResourceRow, name: string) {
    await this.authorization.requireResource(actor, row, 'rename');
    const updated = await this.update(row, { name: Name.parse(name) });
    await this.audit.record(row.owner_id, actor.id, 'resource.rename', row.id);
    return updated;
  }
  async delete(actor: Actor, row: ResourceRow, connection: Queryable = this.db.pool): Promise<void> {
    if (connection === this.db.pool) return this.db.transaction(transaction => this.delete(actor, row, transaction));
    await connection.query('SELECT id FROM resources WHERE id=$1 FOR UPDATE', [row.id]);
    await this.authorization.requireResource(actor, row, 'delete', connection);
    const pending = await this.db.one(
      "SELECT 1 FROM connection_operations WHERE resource_id=$1 AND state IN ('prepared','in_flight','uncertain')",
      [row.id], connection);
    if (pending) fail(409, 'connection_busy', 'Resolve the current token update or reconnect before deleting this connection.');
    // What still uses it is named where the actor can read it, so that it can be deleted or changed first.
    const users = await this.db.all<ResourceRow>(
      'SELECT r.* FROM resource_references ref JOIN resources r ON r.id=ref.resource_id WHERE ref.referenced_id=$1 ORDER BY r.name,r.id',
      [row.id], connection);
    if (users.length) {
      const seen: ResourceRow[] = [];
      for (const user of users) if (await this.authorization.can(actor, user, 'read', connection)) seen.push(user);
      fail(409, 'in_use', seen.length
        ? 'Delete or change what uses this item first: ' + seen.map(user => user.name + ' (' + user.id + ')').join(', ') +
          (seen.length < users.length ? ', and items you cannot read.' : '.')
        : 'Other items you cannot read still use this item.');
    }
    await connection.query('DELETE FROM resources WHERE id=$1', [row.id]);
    await this.audit.record(
      row.owner_id,
      actor.id,
      'resource.delete',
      row.id,
      { kind: row.kind },
      connection,
    );
  }
}
