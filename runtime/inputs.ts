import type { CustodyClient } from '../shared/client.js';
import type { InjectionInput, SourceReference } from '../shared/contracts.js';
import { ItemData, validInputName } from '../shared/contracts.js';
import { atPointer, textValue } from '../shared/values.js';
import { encode } from '../shared/encryption.js';
import type { Connections } from './connections.js';
import type { ConnectionOutputs } from './connection-provider.js';

export function utf8(value: Uint8Array) {
  return new TextDecoder('utf-8', { fatal: true }).decode(value);
}
// A resolved source says whether its connection method delivers it as a file when the input names no format, and
// whether it is a shown value, which is not masked where the command prints it.
export interface ResolvedSource { value: Uint8Array; file?: boolean; shown?: boolean }
export async function processInputs(
  inputs: InjectionInput[], resolve: (source: SourceReference) => Promise<ResolvedSource>,
) {
  const environment: Record<string, string> = {}, files: Record<string, string> = {}, sensitive: string[] = [];
  const names = new Set<string>();
  for (const input of inputs) {
    if (names.has(input.name) || !validInputName(input.name))
      throw new Error('Use distinct, unreserved environment variable names.');
    names.add(input.name);
    const resolved = await resolve(input.source), format = input.format ?? (resolved.file ? 'file' : 'text');
    let value = resolved.value;
    if (format === 'json') value = encode(textValue(atPointer(JSON.parse(utf8(value)), input.pointer ?? '')));
    if (format === 'file') files[input.name] = Buffer.from(value).toString('base64');
    else {
      const text = utf8(value);
      if (text.includes('\0')) throw new Error('Use a file to pass binary content.');
      environment[input.name] = text;
    }
    if (!resolved.shown) sensitive.push(Buffer.from(value).toString('utf8'), Buffer.from(value).toString('base64'),
      Buffer.from(value).toString('base64url'));
  }
  return { environment, files, sensitive };
}

// Opens each input on this machine with the user's own key; a connection renews its tokens here when they expire.
export async function openInputs(custody: CustodyClient, connections: Connections, inputs: InjectionInput[]) {
  const sources = await custody.sourceContents(inputs.map(input => input.source.id));
  const outputs = new Map<string, Promise<ConnectionOutputs>>();
  return processInputs(inputs, async source => {
    const found = sources.get(source.id)!, kept = ItemData.parse(found.content.metadata);
    if (kept.kind === 'application') throw new Error('Choose an item or a connection. An application is used through its connections.');
    const own = async () => {
      const value = await custody.itemValue(found.content, source.output);
      return { value: value.bytes, shown: !value.hidden };
    };
    if (kept.kind === 'values') return own();
    // What the item's method makes of its values is given under the method's outputs, and a value under its own name.
    if (!outputs.has(source.id)) outputs.set(source.id, connections.outputs(source.id, sources, new AbortController().signal));
    const { values, files } = await outputs.get(source.id)!;
    if (source.output && Object.hasOwn(values, source.output))
      return { value: encode(values[source.output]!), file: files.includes(source.output) };
    if (kept.connection.kind === 'entered' && kept.values.some(value => value.name === source.output)) return own();
    throw new Error('Choose an available connection output.');
  });
}
