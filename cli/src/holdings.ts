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

// What a command needs to name a thing and choose what it gives: an item's values by name, and the services a connection
// reaches, the method it was made with, the permissions the service granted when they are known, and the outputs it
// gives. Values stay out.
type Line = { id: string; kind: Kind; name: string; owner: string; values?: string[]; application?: string; services?: string[];
  method?: string; scopes?: string[]; outputs?: string[]; state?: string };
function line(resource: ResourceView, owner: string): Line {
  const named = { id: resource.id, kind: resource.kind, name: resource.name, owner };
  if (resource.kind !== 'item') return named;
  if (resource.data.kind === 'application') return { ...named, application: resource.data.application.methodId };
  if (resource.data.kind === 'values') return { ...named, values: resource.data.values.map(value => value.name) };
  const { connection, values } = resource.data;
  const services = connection.services.map(service => service.name);
  if (connection.kind === 'entered')
    return { ...named, values: values.map(value => value.name), services, method: connection.methodId, outputs: connection.outputs };
  // The tokens Foundation keeps for a managed connection are not a value to choose.
  return { ...named, services, method: connection.methodId,
    ...(connection.scopesStatus === 'unknown' ? {} : { scopes: connection.scopes }), outputs: connection.outputs,
    state: connection.state };
}
// A thing answers to a query that is a part, in any case, of what its line names it by or says it gives, or of the ID of
// a service it reaches, so that a connection is found by its service, method or outputs whatever it was named.
function answers(resource: ResourceView, found: Line, query: string) {
  const services = resource.kind === 'item' && resource.data.kind === 'connection'
    ? resource.data.connection.services.map(service => service.id) : [];
  return [found.id, found.name, ...found.values ?? [], found.application ?? '', ...found.services ?? [], ...services,
    found.method ?? '', ...found.scopes ?? [], ...found.outputs ?? []].some(word => word.toLowerCase().includes(query));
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
    for await (const resource of heldBy(client, owner, { kind })) found.set(resource.id, resource);
  if (!narrow.owner)
    for (const resource of (await client.json('/api/resources/shared', {}, listOf(Resource))).items)
      if (!kind || resource.kind === kind) found.set(resource.id, resource);
  for (const { ownerId } of found.values())
    if (!owners.has(ownerId)) owners.set(ownerId, (await client.json('/api/identities/' + ownerId, {}, identity)).name);
  const wanted = narrow.query?.toLowerCase();
  return [...found.values()].flatMap(resource => {
    const shown = line(resource, owners.get(resource.ownerId)!);
    return !wanted || answers(resource, shown, wanted) ? [shown] : [];
  }).sort((a, b) => a.owner.localeCompare(b.owner) || a.kind.localeCompare(b.kind) || a.name.localeCompare(b.name));
}
