import type { Bucket } from '../server/contents.js';

export class MemoryBucket implements Bucket {
  readonly enabled = true;
  objects = new Map<string, Uint8Array>();
  async put(key: string, body: Uint8Array) {
    this.objects.set(key, body.slice());
  }
  async get(key: string) {
    const value = this.objects.get(key);
    if (!value) throw new Error('Missing object');
    return value.slice();
  }
  async remove(keys: string[]) {
    for (const key of keys) this.objects.delete(key);
  }
}
