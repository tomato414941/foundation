import { readFile } from 'node:fs/promises';
import pg from 'pg';
import type { Configuration } from './config.js';
import { Vault } from './vault.js';
import { migrateRequests } from './migrations/018-single-request-operation.js';
import { migrateItems } from './migrations/019-items.js';
import { migrateUploadHistory } from './migrations/020-upload-history.js';
import { migrateOneKind } from './migrations/021-one-kind.js';
import { migrateNames } from './migrations/022-names.js';
import { migrateEnteredValues } from './migrations/023-entered-values.js';
import { migrateValuesKeptApart } from './migrations/024-values-kept-apart.js';
import { migrateItemKinds } from './migrations/026-item-kinds.js';
import { migrateTransfers } from './migrations/030-transfers.js';
import { Authorization } from './authorization.js';
import type { Bucket } from './contents.js';
import type { PoolClient, QueryResultRow } from 'pg';

export type Queryable = Pick<pg.Pool, 'query'>;
export const SchemaMigration = '001-foundation-schema';
// What a migration reaches beyond the database: the bucket stored content is kept in, and who may do what.
export interface MigrationServices { bucket: Bucket; authorization: Authorization }
type Migration = [name: string, migrate?: (client: Queryable, vault: Vault, services: MigrationServices) => Promise<void | (() => Promise<void>)>];
// Migrations apply in this order. An entry without a function runs the SQL file of that name.
const Migrations: Migration[] = [['012-ssh-records'], ['013-no-key-rotations'], ['014-server-decided-sealing'], ['015-no-payments'],
  ['016-no-request-links'], ['017-ssh-connections'], ['018-single-request-operation', migrateRequests], ['019-items', migrateItems],
  ['020-upload-history', migrateUploadHistory], ['021-one-kind', migrateOneKind], ['022-names', migrateNames],
  ['023-entered-values', migrateEnteredValues], ['024-values-kept-apart', migrateValuesKeptApart], ['025-content-segments'],
  ['026-item-kinds', migrateItemKinds], ['027-no-account-merge'], ['028-no-custom-services-methods'],
  ['029-principal-roles'], ['030-transfers', migrateTransfers], ['031-oauth-relay-browser']];
const RequiredMigrations = [SchemaMigration, ...Migrations.map(([name]) => name)];
export class Database {
  readonly pool: pg.Pool;
  constructor(url: string, options: { max?: number; schema?: string } = {}) {
    if (options.schema && !/^[a-z][a-z0-9_]*$/.test(options.schema))
      throw new Error('Invalid database schema');
    this.pool = new pg.Pool({
      connectionString: url,
      max: options.max ?? 12,
      connectionTimeoutMillis: 10_000,
      idleTimeoutMillis: 30_000,
      options: `-c statement_timeout=30000${options.schema ? ' -c search_path=' + options.schema : ''}`,
    });
  }
  // A migration may leave what is outside the database to be done once its change is made, as removing what it replaced.
  async migrate(config: Configuration, bucket: Bucket) {
    const services: MigrationServices = { bucket, authorization: new Authorization(this) }, afterwards: Array<() => Promise<void>> = [];
    await this.transaction(async (client) => {
      await client.query('SELECT pg_advisory_xact_lock(736023741)');
      const installed = await this.one<{ principals: string | null; migrations: string | null }>(
        "SELECT to_regclass('principals') AS principals,to_regclass('schema_migrations') AS migrations", [], client);
      // An empty database starts from the current schema; one in use goes on from the migrations it has applied.
      if (!installed?.migrations || !await this.one('SELECT 1 FROM schema_migrations WHERE name=$1', [SchemaMigration], client)) {
        if (installed?.principals) throw new Error('This database was not prepared by Foundation migrations.');
        await client.query(await readFile(new URL('./schema.sql', import.meta.url), 'utf8'));
        for (const name of RequiredMigrations) await client.query('INSERT INTO schema_migrations(name) VALUES($1) ON CONFLICT DO NOTHING', [name]);
      }
      for (const [name, migrate] of Migrations) {
        if (await this.one('SELECT 1 FROM schema_migrations WHERE name=$1', [name], client)) continue;
        if (migrate) {
          const then = await migrate(client, await Vault.open(client, config), services);
          if (then) afterwards.push(then);
        } else {
          await client.query(await readFile(new URL(`./migrations/${name}.sql`, import.meta.url), 'utf8'));
        }
        await client.query('INSERT INTO schema_migrations(name) VALUES($1)', [name]);
      }
    });
    for (const then of afterwards) await then();
  }
  async assertReady() {
    const installed = await this.one<{ migrations: string | null }>("SELECT to_regclass('schema_migrations') AS migrations");
    const applied = installed?.migrations ? await this.all<{ name: string }>('SELECT name FROM schema_migrations') : [];
    if (RequiredMigrations.some(name => !applied.some(row => row.name === name)))
      throw new Error('Apply database migrations with npm run migrate before starting Foundation.');
  }
  async all<T extends QueryResultRow>(
    sql: string,
    values: unknown[] = [],
    connection: Queryable = this.pool,
  ): Promise<T[]> {
    return (await connection.query<T>(sql, values)).rows;
  }
  async one<T extends QueryResultRow>(
    sql: string,
    values: unknown[] = [],
    connection: Queryable = this.pool,
  ): Promise<T | undefined> {
    return (await this.all<T>(sql, values, connection))[0];
  }
  async transaction<T>(run: (client: PoolClient) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const result = await run(client);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }
  async close() {
    await this.pool.end();
  }
}
export const iso = (value: Date | string) =>
  value instanceof Date ? value.toISOString() : new Date(value).toISOString();
