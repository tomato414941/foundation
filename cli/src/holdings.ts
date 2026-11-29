import { z } from 'zod';
import { Resource, ResourceKind, listOf } from '../../shared/contracts.js';
import type { ResourceView } from '../../shared/contracts.js';
import type { Client } from './client.js';

type Kind = z.infer<typeof ResourceKind>;
const identity = z.object({ name: z.string() });

// What a principal holds, page by page, narrowed to a kind, to names that contain the query, or to the items that hold a
// connection or are applications.
export async function* heldBy(client: Client, owner: string,
  narrow: { kind?: Kind; query?: string; holding?: 'connection' | 'application' } = {}): AsyncGenerator<ResourceView> {
  let after: string | null = null;
  do {
    const page: { items: ResourceView[]; next: string | null } = await client.json('/api/principals/' + owner + '/resources?' +
      new URLSearchParams({ limit: '200', ...(narrow.kind ? { kind: narrow.kind } : {}), ...(narrow.query ? { query: narrow.query } : {}),
        ...(narrow.holding ? { holding: narrow.holding } : {}),
        ...(after ? { after } : {}) }), {}, listOf(Resource));
    yield* page.items;
    after = page.next;
  } while (after);
}

// What a command needs to name a thing and choose what it gives: an item's values by name, and the services it reaches
// with the outputs its method gives. Values stay out.
function line(resource: ResourceView, owner: string) {
  const named = { id: resource.id, kind: resource.kind, name: resource.name, owner };
  if (resource.kind !== 'item') return named;
  const { method, connection, application, values } = resource.data;
  if (application) return { ...named, application: application.methodId };
  // The tokens Foundation keeps for a connection are not a value to choose.
  const own = connection && !method ? {} : { values: values.map(value => value.name) };
  return connection ? { ...named, ...own, services: connection.services.map(service => service.name), outputs: connection.outputs,
    state: connection.state } : { ...named, ...own };
}

// Everything this machine may read: what each principal it may read holds and what others let it read, or what one
// owner holds when an owner is named.
export async function holdings(client: Client, narrow: { query?: string; kind?: string; owner?: string }) {
  const parsed = narrow.kind === undefined ? undefined : ResourceKind.safeParse(narrow.kind);
  if (parsed && !parsed.success) throw new Error('Choose a kind: ' + ResourceKind.options.join(', ') + '.');
  const kind = parsed?.data;
  const owners = new Map((await client.session()).principals.map(principal => [principal.id, principal.name]));
  const found = new Map<string, ResourceView>();
  for (const owner of narrow.owner ? [narrow.owner] : owners.keys())
    for await (const resource of heldBy(client, owner, { kind, query: narrow.query })) found.set(resource.id, resource);
  if (!narrow.owner) {
    const wanted = narrow.query?.toLowerCase();
    for (const resource of (await client.json('/api/resources/shared', {}, listOf(Resource))).items)
      if ((!kind || resource.kind === kind) && (!wanted || resource.name.toLowerCase().includes(wanted))) found.set(resource.id, resource);
  }
  for (const { ownerId } of found.values())
    if (!owners.has(ownerId)) owners.set(ownerId, (await client.json('/api/identities/' + ownerId, {}, identity)).name);
  return [...found.values()].map(resource => line(resource, owners.get(resource.ownerId)!))
    .sort((a, b) => a.owner.localeCompare(b.owner) || a.kind.localeCompare(b.kind) || a.name.localeCompare(b.name));
}
