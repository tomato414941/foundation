import { z } from 'zod';
import type { ApiApp } from './app.js';
import { actor } from './app.js';
import type { Context } from './context.js';
import { principal } from './authorization.js';
import { fail } from './errors.js';
import * as C from '../shared/contracts.js';
import * as P from '../shared/protocol.js';

export async function routesTransfers(app: ApiApp, context: Context) {
  const { authorization, principals, resources, custody, relations, transfers } = context;

  // Same-controller item transfer: immediate re-seal and owner change.
  app.post(
    '/api/resources/:id/transfer',
    {
      bodyLimit: 40 * 1024 * 1024,
      schema: {
        params: C.IdParams,
        body: P.ResourceTransfer,
        response: { 200: C.Resource },
      },
    },
    async (request) => {
      const who = actor(request);
      const row = await resources.get(request.params.id);
      await authorization.requireResource(who, row, 'transfer');
      const updated = await custody.transfer(who, request.body.to, {
        id: row.id,
        name: row.name,
        ownerId: request.body.to,
        version: request.body.version,
        content: request.body.content,
      });
      return resources.view(who, updated);
    },
  );

  // Same-controller principal transfer recipients: requires both transfer on id and stands on to.
  app.get(
    '/api/principals/:id/transfer-recipients',
    {
      schema: {
        params: C.IdParams,
        querystring: z.object({ to: C.Id }),
        response: { 200: C.listOf(P.KeySharingItem) },
      },
    },
    async (request) => {
      const who = actor(request);
      await authorization.requirePrincipal(who, request.params.id, 'transfer');
      await principals.get(request.query.to);
      if (!await authorization.holds(who.id, principal(request.query.to), 'stands'))
        fail(403, 'forbidden', 'Use a transfer proposal to transfer a principal to another owner.');
      return principals.keySharing.plan(who, request.params.id, request.query.to);
    },
  );

  // Same-controller principal transfer: immediate subtree re-seal and owner change.
  app.post(
    '/api/principals/:id/transfer',
    {
      bodyLimit: 32 * 1024 * 1024,
      schema: {
        params: C.IdParams,
        body: z.object({ to: C.Id, contents: P.KeyUpdates.optional() }).strict(),
        response: { 200: C.Ok },
      },
    },
    async (request) => {
      const who = actor(request);
      await principals.get(request.params.id);
      await relations.transfer(who, request.params.id, request.body.to, request.body.contents);
      return { ok: true as const };
    },
  );

  // Cross-party two-phase transfers.
  app.get(
    '/api/transfers',
    {
      schema: {
        querystring: C.PageQuery,
        response: { 200: C.listOf(C.TransferView) },
      },
    },
    (request) => transfers.list(actor(request), request.query.limit, request.query.after),
  );

  app.post(
    '/api/transfers',
    {
      schema: {
        body: C.TransferCreate,
        response: { 201: C.TransferView },
      },
    },
    async (request, reply) => reply.code(201).send(await transfers.propose(actor(request), request.body)),
  );

  app.get(
    '/api/transfers/:id',
    {
      schema: {
        params: C.IdParams,
        response: { 200: C.TransferView },
      },
    },
    (request) => transfers.get(actor(request), request.params.id),
  );

  app.post(
    '/api/transfers/:id/accept',
    {
      schema: {
        params: C.IdParams,
        body: z.object({}).strict(),
        response: { 200: C.TransferView },
      },
    },
    (request) => transfers.accept(actor(request), request.params.id),
  );

  app.post(
    '/api/transfers/:id/decline',
    {
      schema: {
        params: C.IdParams,
        body: z.object({}).strict(),
        response: { 200: C.TransferView },
      },
    },
    (request) => transfers.decline(actor(request), request.params.id),
  );

  app.post(
    '/api/transfers/:id/cancel',
    {
      schema: {
        params: C.IdParams,
        body: z.object({}).strict(),
        response: { 200: C.TransferView },
      },
    },
    (request) => transfers.cancel(actor(request), request.params.id),
  );

  app.get(
    '/api/transfers/:id/recipients',
    {
      schema: {
        params: C.IdParams,
        response: { 200: P.TransferRecipients },
      },
    },
    (request) => transfers.recipients(actor(request), request.params.id),
  );

  app.post(
    '/api/transfers/:id/complete',
    {
      bodyLimit: 40 * 1024 * 1024,
      schema: {
        params: C.IdParams,
        body: P.TransferComplete,
        response: { 200: P.TransferCompleteResult },
      },
    },
    (request) => transfers.complete(actor(request), request.params.id, request.body),
  );
}
