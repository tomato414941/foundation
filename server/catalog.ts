import { browserExchange, connectionMethod, requiresApp } from '../shared/connection-methods.js';
import { readdir, readFile } from 'node:fs/promises';
import {
  CatalogEntry,
  CatalogMethod,
  MethodDefinition,
  ServiceDefinition,
  ServiceInputDefinition,
} from '../shared/contracts.js';
import type {
  CatalogConnectionMethod,
  CatalogService,
  MethodDescription,
  ServiceDescription,
  ServiceDefinitionInput,
} from '../shared/contracts.js';
import type { Resources } from './resources.js';
import { fail } from './errors.js';

export class Catalog {
  private constructor(
    readonly definitions: Map<string, ServiceDescription>,
    readonly methods: Map<string, MethodDescription>,
  ) {}
  static async load(resources: Resources) {
    const directory = new URL('./catalog/', import.meta.url),
      definitions = new Map<string, ServiceDescription>(),
      methods = new Map<string, MethodDescription>(),
      catalog = new Catalog(definitions, methods);
    const methodDirectory = new URL('methods/', directory);
    for (const filename of (await readdir(methodDirectory)).filter(name => name.endsWith('.json')).sort()) {
      const { id, ...data } = JSON.parse(await readFile(new URL(filename, methodDirectory), 'utf8'));
      if (typeof id !== 'string' || !id || methods.has(id)) throw new Error('Use distinct catalog method IDs.');
      methods.set(id, MethodDefinition.parse(data));
    }
    for (const filename of (await readdir(directory)).filter((name) => name.endsWith('.json')).sort()) {
      const { id: rawId, ...data } = JSON.parse(await readFile(new URL(filename, directory), 'utf8'));
      const id = String(rawId),
        input = ServiceInputDefinition.parse(data),
        references: Record<string, string> = {};
      for (const [key, value] of Object.entries(input.methods)) {
        const methodId = typeof value === 'string' ? value : id + ':' + key;
        if (typeof value !== 'string') {
          if (methods.has(methodId)) throw new Error('Use distinct catalog method IDs.');
          methods.set(methodId, MethodDefinition.parse(value));
        }
        references[key] = methodId;
      }
      catalog.checkTargets(input);
      definitions.set(id, ServiceDefinition.parse({ ...input, methods: references }));
    }
    for (const service of definitions.values())
      for (const methodId of Object.values(service.methods))
        if (!methods.has(methodId))
          throw new Error('A catalog service references an unknown connection method.');
    resources.connectionServices = (methodId) => catalog.servicesForMethod(methodId);
    resources.connectionMethod = (id) => catalog.connectionMethod(id);
    return catalog;
  }
  private checkTargets(input: ServiceDefinitionInput) {
    const ids = new Set<string>();
    for (const target of input.targets ?? []) {
      if (ids.has(target.id) || target.methods.some(key => !(key in input.methods)))
        fail(400, 'invalid_target', 'Use unique connection targets and their declared methods.');
      ids.add(target.id);
    }
    if (input.targets?.length && Object.keys(input.methods).some(key => !input.targets!.some(target => target.methods.includes(key))))
      fail(400, 'invalid_target', 'Assign every connection method to a target.');
  }
  connectionMethod(id: string): MethodDescription | null {
    return this.methods.get(id) ?? null;
  }
  method(id: string): MethodDescription {
    const builtin = this.methods.get(id);
    if (!builtin) fail(404, 'not_found', 'The connection method was not found.');
    return builtin;
  }
  methodView(id: string, value: MethodDescription): CatalogConnectionMethod {
    return CatalogMethod.parse({
      id,
      ...value,
      availability: requiresApp(value) ? 'app-required' : 'ready',
      defaultName: value.name,
      registration: { kind: connectionMethod(value).browserAuthorization ? 'authorization' : 'input',
        device: browserExchange(value) === 'unavailable' ? 'cli' : 'browser', browserExchange: browserExchange(value), tokenAlternatives: [] },
    });
  }
  listMethods(): CatalogConnectionMethod[] {
    const services = [...this.definitions.entries()];
    const methods = [...this.methods]
      .map(([id, data]) => this.methodView(id, data))
      .sort((a, b) => a.name.localeCompare(b.name));
    for (const method of methods) {
      const names = [...new Set(services.filter(([, service]) => Object.values(service.methods).includes(method.id)).map(([, service]) => service.name))];
      if (names.length === 1) method.defaultName = names[0]!;
      const targets = services.flatMap(([, service]) => (service.targets ?? [])
        .filter(target => target.methods.some(key => service.methods[key] === method.id))
        .map(target => service.name + ' / ' + target.name));
      if (targets.length === 1) method.defaultName = targets[0]!;
      if (method.registration.device !== 'cli') continue;
      const siblings = new Set(services.filter(([, service]) => Object.values(service.methods).includes(method.id))
        .flatMap(([, service]) => service.targets?.length
          ? service.targets.filter(target => target.methods.some(key => service.methods[key] === method.id))
            .flatMap(target => target.methods.map(key => service.methods[key]!))
          : Object.values(service.methods)));
      method.registration.tokenAlternatives = methods.filter(candidate => siblings.has(candidate.id) &&
        candidate.kind === 'token' && !candidate.config.resolver).map(candidate => candidate.id);
    }
    return methods;
  }
  servicesForMethod(methodId: string) {
    return [...this.definitions.entries()]
      .filter(([, service]) => Object.values(service.methods).includes(methodId))
      .map(([id, service]) => ({ id, name: service.name }))
      .sort((a, b) => a.name.localeCompare(b.name));
  }
  list(): CatalogService[] {
    const methods = this.listMethods(),
      byId = new Map(methods.map((method) => [method.id, method]));
    return [...this.definitions.entries()]
      .map(([id, data]) =>
        CatalogEntry.parse({
          ...data,
          id,
          methods: Object.fromEntries(
            Object.entries(data.methods)
              .filter(([, methodId]) => byId.has(methodId))
              .map(([key, methodId]) => [key, byId.get(methodId)]),
          ),
        }),
      )
      .sort((a, b) => a.name.localeCompare(b.name));
  }
}
