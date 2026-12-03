import type { Authorization } from './authorization.js';
import type { Principals } from './principals.js';
import type { Relations } from './relations.js';
import type { Resources } from './resources.js';
import type { Catalog } from './catalog.js';
import type { Integrations } from './integrations.js';
import type { Custody } from './custody.js';
import { DefinitionRegistry } from './definitions.js';
import { definePrincipals } from './operation-definitions/principals.js';
import { defineResources } from './operation-definitions/resources.js';
import { defineConnections } from './operation-definitions/connections.js';

export interface OperationServices {
  authorization: Authorization; principals: Principals; relations: Relations; resources: Resources;
  catalog: Catalog; integrations: Integrations; custody: Custody;
}

export function builtinDefinitions(services: OperationServices) {
  const definitions = new DefinitionRegistry();
  definePrincipals(definitions, services);
  defineResources(definitions, services);
  defineConnections(definitions, services);
  return definitions;
}
