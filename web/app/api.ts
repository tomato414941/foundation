import { redirect } from 'react-router';
import { z } from 'zod';
import { Ok } from '../../shared/contracts';
import { Session } from '../../shared/session';
import type { SessionView } from '../../shared/session';
import { ClientFailure } from '../../shared/client';
import type { JsonApi } from '../../shared/client';
import { RequestView } from '../../shared/operations';
import type { PrincipalView } from '../../shared/contracts';
import { heldKeys } from './keys';

export class ApiFailure extends Error {
  constructor(
    public code: string,
    public status = 400,
  ) {
    super(code);
  }
}
export async function api<T = unknown>(
  path: string,
  options: { method?: string; body?: unknown; signal?: AbortSignal } = {},
  schema?: z.ZodType<T>,
): Promise<T> {
  let response: Response;
  try {
    response = await fetch('/api' + path, {
      method: options.method ?? 'GET',
      credentials: 'same-origin',
      signal: options.signal,
      headers: options.body !== undefined ? { 'content-type': 'application/json' } : {},
      ...(options.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') throw error;
    throw new ApiFailure('network', 0);
  }
  const value: unknown = response.status === 204 ? null : await response.json();
  if (!response.ok)
    throw new ApiFailure(
      response.status === 429
        ? 'rate_limit'
        : ((value as { error?: { code?: string } }).error?.code ?? 'failure'),
      response.status,
    );
  return schema ? schema.parse(value) : (value as T);
}
// A change returns its result, or the request it became when it needs another principal's agreement.
export const Changed = z.union([Ok, RequestView]);
export async function session(request?: Request): Promise<SessionView> {
  return api('/session', { signal: request?.signal }, Session);
}
// Where to come back to. A link's fragment never reaches the loader, so the address bar's is kept when it is this page's.
function here(request: Request) {
  const url = new URL(request.url);
  return encodeURIComponent(url.pathname + url.search + (location.pathname === url.pathname ? location.hash : ''));
}
// Pages that use private keys first prepare this device. A request link's session answers only its own request.
export async function holdingKeys(request: Request, principal: Pick<PrincipalView, 'id' | 'publicKey'>) {
  if (!(await heldKeys(principal))) throw redirect('/keys?returnTo=' + here(request));
}
export async function signedIn(request: Request, options: { keys?: boolean } = {}) {
  const data = await session(request);
  if (!data.principal) throw redirect('/signin?returnTo=' + here(request));
  if (options.keys !== false) await holdingKeys(request, data.principal);
  return data;
}
export function safeReturn(value: string | null | undefined, fallback = '/') {
  return value?.startsWith('/') && !value.startsWith('//') && !/[\\\u0000-\u001f]/.test(value)
    ? value
    : fallback;
}
export function formText(form: FormData, name: string) {
  return String(form.get(name) ?? '').trim();
}
export function jsonField<T>(form: FormData, name: string, fallback: T): T {
  const value = formText(form, name);
  try {
    return value ? (JSON.parse(value) as T) : fallback;
  } catch {
    throw new ApiFailure('invalid_json');
  }
}
export function errorCode(error: unknown) {
  return error instanceof ApiFailure || error instanceof ClientFailure
    ? error.code
    : error instanceof Error && ['NotAllowedError', 'AbortError', 'WebAuthnError'].includes(error.name)
      ? 'passkey_cancelled'
      : 'failure';
}
export async function actionResult<T>(action: () => Promise<T>) {
  try {
    return await action();
  } catch (error) {
    if (error instanceof Response) throw error;
    return { error: errorCode(error) };
  }
}
// The bytes at an API path, and bytes put at one, as a value kept apart from its item is read and put a segment at a time.
async function binary(path: string, init: RequestInit) {
  let response: Response;
  try {
    response = await fetch('/api' + path, { credentials: 'same-origin', ...init });
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') throw error;
    throw new ApiFailure('network', 0);
  }
  if (!response.ok) {
    const value: unknown = await response.json().catch(() => null);
    throw new ApiFailure(response.status === 429 ? 'rate_limit'
      : ((value as { error?: { code?: string } } | null)?.error?.code ?? 'failure'), response.status);
  }
  return response;
}
// What the shared clients reach Foundation through from this browser.
export const browserApi: JsonApi = {
  json: (path, options, schema) => api(path.slice(4), options, schema),
  bytes: async path => new Uint8Array(await (await binary(path.slice(4), {})).arrayBuffer()),
  put: async (path, body) => {
    await binary(path.slice(4), { method: 'PUT', headers: { 'content-type': 'application/octet-stream' }, body: new Uint8Array(body) });
  },
};
