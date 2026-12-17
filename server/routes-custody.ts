import { z } from 'zod';
import type { ApiApp } from './app.js';
import { actor } from './app.js';
import { ConnectionSharing } from './connection-sharing.js';
import type { Context } from './context.js';
import * as C from '../shared/contracts.js';
import * as P from '../shared/protocol.js';
import { ConnectionShare } from '../shared/connection-sharing.js';
import { segmentBytes, segmentOverhead } from '../shared/encryption.js';
import { fail } from './errors.js';

export async function routesCustody(app: ApiApp, context: Context) {
  const { custody, contents, connectionOperations: operations } = context;
  // A value too large for its item to carry is kept apart from it: its device puts it here in encrypted segments, in
  // order, and names it in the item it saves; whoever may open the item reads them.
  app.addContentTypeParser('application/octet-stream', { parseAs: 'buffer', bodyLimit: segmentBytes + segmentOverhead },
    (_request, body, done) => done(null, body));
  const SegmentParams = C.IdParams.extend({ index: z.coerce.number().int().min(0).max(999_999) });
  app.post('/api/contents', {
    schema: { body: z.object({ replaces: C.Id.optional() }).strict(), response: { 201: z.object({ id: C.Id }) } },
  }, async (request, reply) => reply.code(201).send(await contents.create(actor(request), request.body.replaces)));
  app.delete('/api/contents/:id', {
    schema: { params: C.IdParams, response: { 204: z.null() } },
  }, async (request, reply) => {
    await contents.cancel(actor(request), request.params.id);
    return reply.code(204).send(null);
  });
  app.put('/api/contents/:id/segments/:index', {
    schema: { params: SegmentParams, response: { 200: C.Ok } },
  }, async request => {
    if (!Buffer.isBuffer(request.body)) fail(400, 'binary_required', 'Put the segment as application/octet-stream.');
    await contents.put(actor(request), request.params.id, request.params.index, request.body);
    return { ok: true as const };
  });
  app.get('/api/contents/:id/segments/:index', {
    schema: { params: SegmentParams },
  }, async (request, reply) => reply.header('content-type', 'application/octet-stream').header('cache-control', 'no-store')
    .send(Buffer.from(await contents.segment(actor(request), request.params.id, request.params.index))));
  app.post('/api/oauth/relays', {
    schema: { body: P.RegisterRelay, response: { 201: P.OAuthRelay } },
  }, async (request, reply) => {
    const browser = !request.headers.authorization && Boolean(request.cookies.foundation_session) ? request.browser : null;
    return reply.code(201).send(await context.oauthRelays.register(actor(request), request.body, browser));
  });
  app.get('/api/oauth/relays/:id', {
    schema: { params: C.IdParams, response: { 200: P.OAuthRelay } },
  }, request => context.oauthRelays.get(actor(request), request.params.id));
  app.get('/api/principals/:id/reprotection', {
    schema: { params: C.IdParams, response: { 200: C.listOf(P.Reprotection) } },
  }, async request => ({ items: await custody.pending(actor(request), request.params.id), next: null }));
  app.get('/api/resources/:id/custody', {
    schema: { params: C.IdParams, response: { 200: P.ProtectedRead } },
  }, request => custody.read(actor(request), request.params.id));
  const sharing = new ConnectionSharing(custody), shareParams = C.IdParams.extend({ principalId: C.Id });
  app.get('/api/connections/:id/shares/:principalId/recipients', {
    schema: { params: shareParams, querystring: z.object({ permission: C.ItemSharePermission }),
      response: { 200: P.KeySharingItem.nullable() } },
  }, request => sharing.recipients(actor(request), request.params.id, request.params.principalId, request.query.permission));
  app.put('/api/connections/:id/shares/:principalId', {
    schema: { params: shareParams, body: ConnectionShare, response: { 200: C.Ok } },
  }, request => sharing.save(actor(request), request.params.id, request.params.principalId, request.body));
  app.put('/api/connections/:id/token', {
    schema: { params: C.IdParams, body: P.IssuedToken, response: { 200: C.Ok } },
  }, async request => {
    await operations.saveToken(actor(request), request.params.id, request.body.content, request.body.appRevision);
    return { ok: true as const };
  });
  app.post('/api/connection-operations', {
    schema: { body: P.PrepareRenewal, response: { 201: P.RenewalOperation } },
  }, async (request, reply) => reply.code(201).send(await operations.prepare(actor(request), request.body.id,
    request.body.resourceId, request.body.expectedRevision)));
  app.get('/api/connections/:id/operation', {
    schema: { params: C.IdParams, response: { 200: P.RenewalOperation.nullable() } },
  }, request => operations.state(actor(request), request.params.id));
  app.post('/api/connection-operations/:id/dispatch', {
    schema: { params: C.IdParams, body: P.Fence, response: { 200: P.RenewalOperation } },
  }, request => operations.dispatch(actor(request), request.params.id, request.body.fence));
  app.post('/api/connection-operations/:id/commit', {
    schema: { params: C.IdParams, body: P.RenewalResult, response: { 200: P.SealedItem } },
  }, request => operations.commit(actor(request), request.params.id, request.body.fence, request.body.content));
  app.post('/api/connection-operations/:id/uncertain', {
    schema: { params: C.IdParams, body: P.Fence, response: { 200: C.Ok } },
  }, async request => { await operations.uncertain(actor(request), request.params.id, request.body.fence); return { ok: true as const }; });
  app.post('/api/connection-operations/:id/refused', {
    schema: { params: C.IdParams, body: P.Fence, response: { 200: P.RenewalOperation } },
  }, request => operations.refused(actor(request), request.params.id, request.body.fence));
  app.post('/api/connection-operations/:id/abort', {
    schema: { params: C.IdParams, body: P.Fence, response: { 200: P.RenewalOperation } },
  }, request => operations.abort(actor(request), request.params.id, request.body.fence));
}
