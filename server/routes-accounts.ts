import { Readable } from 'node:stream';
import type { ApiApp } from './app.js';
import { actor } from './app.js';
import type { Context } from './context.js';
import { Accounts } from './accounts.js';
import * as C from '../shared/contracts.js';

export async function routesAccounts(app: ApiApp, context: Context) {
  const accounts = new Accounts(context);
  app.get('/api/principals/:id/export', { schema: { params: C.IdParams } }, async (request, reply) => {
    const entries = accounts.export(actor(request), request.params.id),
      first = await entries.next();
    async function* stream() {
      if (!first.done) yield first.value;
      yield* entries;
    }
    return reply
      .type('application/x-ndjson')
      .header('content-disposition', 'attachment; filename="foundation-export.ndjson"')
      .send(Readable.from(stream()));
  });
  app.delete(
    '/api/principals/:id',
    { schema: { params: C.IdParams, response: { 200: C.Ok } } },
    async (request) => {
      await accounts.remove(actor(request), request.params.id);
      return { ok: true as const };
    },
  );
}
