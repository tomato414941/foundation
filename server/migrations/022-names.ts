import type { Queryable } from '../database.js';

// Names stay apart among what an owner holds of a kind, except among items that reach a service: those that hold a
// connection, and now those whose values were entered for a method. An application and another item still share a name.
export async function migrateNames(db: Queryable) {
  await db.query('DROP INDEX resources_name');
  await db.query(`CREATE UNIQUE INDEX resources_name ON resources(owner_id,kind,name,(kind='item' AND data ? 'application'))
    WHERE NOT (data ? 'connection' OR data ? 'method')`);
}
