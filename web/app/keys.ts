import { startAuthentication, startRegistration } from '@simplewebauthn/browser';
import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/browser';
import type { JWK } from 'jose';
import type { PrincipalView, PublicEncryptionKey, SealedContent } from '../../shared/contracts';
import {
  IdentityKeys, base64url, decode, encode, hold, newEncryptionKey, newIdentityKeys, open, publicPart, unbase64url, unwrap, wrap,
} from '../../shared/encryption';
import type { IdentityKeysValue } from '../../shared/encryption';
import { canonical } from '../../shared/digest';
import { Session } from '../../shared/session';
import { api, ApiFailure, errorCode, session } from './api';
import { stored } from './storage';
import { useSyncExternalStore } from 'react';
import { Resource, listOf } from '../../shared/contracts';
import { KeySharingItem } from '../../shared/protocol';
import { openExportLine } from '../../shared/custody';

const unlocked = new Map<string, IdentityKeysValue>();
// The private key this browser keeps for a principal, which it cannot read back, with its public key.
type HeldIdentity = { publicKey: PublicEncryptionKey; privateKey: CryptoKey };
const held = new Map<string, HeldIdentity>();
const keyName = (id: string) => 'keys:' + id;
const seed = encode('Foundation passkey identity keys v2');
type Verified = {
  principalId: string;
  credentialId: string;
  wrappedKey: string | null;
  publicKey: PublicEncryptionKey | null;
  returnTo: string;
};
export async function getIdentity(id: string): Promise<HeldIdentity | null> {
  const identity = held.get(id) ?? await stored('keys', 'readonly', store => store.get(keyName(id)));
  if (!identity?.publicKey || !(identity.privateKey instanceof CryptoKey)) return null;
  held.set(id, identity);
  return identity;
}
export async function getKey(id: string, publicKey?: PublicEncryptionKey | null): Promise<CryptoKey | null> {
  const identity = await getIdentity(id);
  if (!identity || (publicKey && canonical(identity.publicKey) !== canonical(publicKey))) return null;
  return identity.privateKey;
}
// The private key this browser holds for the principal while it is still the principal's. Keys made again by a key
// reset are forgotten here.
export async function heldKeys(principal: Pick<PrincipalView, 'id' | 'publicKey'>) {
  const identity = await getIdentity(principal.id);
  if (!identity) return null;
  if (principal.publicKey && canonical(identity.publicKey) === canonical(principal.publicKey)) return identity;
  await forget(principal.id);
  return null;
}
async function forget(id: string) {
  held.delete(id);
  unlocked.delete(id);
  await stored('keys', 'readwrite', store => store.delete(keyName(id)));
}
function matchesPublicKey(keys: IdentityKeysValue, publicKey: PublicEncryptionKey | null) {
  return publicKey && canonical(publicPart(keys.encryption)) === canonical(publicKey);
}
// The private keys this page opened for the principal, while they are still its keys.
export const unlockedKeys = (id: string) => unlocked.get(id) ?? null;
// Keeps the private key in this browser, where it cannot be read back, and in this page, to wrap it for another way in.
async function keep(id: string, keys: IdentityKeysValue) {
  const publicKey = publicPart(keys.encryption), previous = await getIdentity(id);
  if (previous && canonical(previous.publicKey) !== canonical(publicKey)) throw new ApiFailure('encryption_key_changed');
  const identity = { publicKey, privateKey: await hold(keys.encryption) };
  await stored('keys', 'readwrite', store => store.put(identity, keyName(id)));
  held.set(id, identity);
  unlocked.set(id, keys);
}
export type Resealing = {
  requestId?: string;
  running: boolean;
  completed: number;
  total: number | null;
  done: number;
  failed: Array<{ id: string; name: string | null; code: string }>;
  error: string | null;
};
const resealing = new Map<string, Resealing>(), watching = new Set<() => void>();
// One pass at a time for each principal: a pass asked for while another runs starts after it, so that the two never
// seal the same item at once.
const passes = new Map<string, Promise<Resealing | null>>();
function reseal(id: string, requestId?: string) {
  let state: Resealing = { requestId, running: true, completed: 0, total: null, done: 0, failed: [], error: null };
  const publish = (change: Partial<Resealing>) => {
    const previous = state;
    state = { ...state, ...change };
    // A newer queued pass owns the notice while it waits; an older pass must not overwrite it.
    if (resealing.get(id) !== previous) return;
    resealing.set(id, state);
    for (const notify of watching) notify();
  };
  resealing.set(id, state);
  for (const notify of watching) notify();
  const pass = (passes.get(id) ?? Promise.resolve(null)).catch(() => null).then(async () => {
    try {
      if (!(await getIdentity(id))) {
        publish({ running: false, error: requestId ? 'key_locked' : null });
        return requestId ? state : null;
      }
      const { custodyClient } = await import('./custody');
      const client = await custodyClient(id);
      const { done, failed } = await client.reprotectPending(publish);
      publish({ done: done.length });
      // A pass may leave an item unchanged, for example while its token is being renewed. Check what still needs
      // sealing before reporting that everyone can open their items.
      const pending = await client.pendingProtection();
      const pendingIds = new Set(pending.map(item => item.id));
      const remaining = await Promise.all(pending.map(async item => ({
        ...(failed.find(failure => failure.id === item.id) ?? { id: item.id, code: 'resealing_deferred' }),
        name: await api('/resources/' + item.id, {}, Resource).then(resource => resource.name, () => null) })));
      publish({ running: false, done: done.filter(item => !pendingIds.has(item)).length, failed: remaining });
    } catch (error) {
      publish({ running: false, error: errorCode(error) });
    }
    return state;
  });
  passes.set(id, pass);
  return pass;
}
// Seals the items at once for whoever may open them and they are not sealed for yet, as after a line lets someone in.
export async function resealNow(id: string, requestId?: string) {
  return reseal(id, requestId);
}
export function useResealing(id: string | undefined) {
  return useSyncExternalStore(notify => { watching.add(notify); return () => watching.delete(notify); },
    () => (id ? resealing.get(id) ?? null : null), () => null);
}
export async function clearKeys() {
  unlocked.clear();
  held.clear();
  for (const notify of watching) notify();
  await stored('keys', 'readwrite', (store) => store.clear());
}
function prf(credential: AuthenticationResponseJSON | RegistrationResponseJSON): Uint8Array | null {
  const output = credential.clientExtensionResults as { prf?: { results?: { first?: ArrayBuffer } } };
  const value = output.prf?.results?.first;
  return value ? new Uint8Array(value) : null;
}
function verificationCredential(credential: AuthenticationResponseJSON | RegistrationResponseJSON) {
  const { prf: _prf, ...extensions } = credential.clientExtensionResults as Record<string, unknown>;
  return { ...credential, clientExtensionResults: extensions };
}
// For a principal, the server offers only the passkeys that hold its private key, or the one passkey named.
async function assertion(principalId?: string, credentialId?: string) {
  const data = await api<{ challengeId: string; options: PublicKeyCredentialRequestOptionsJSON }>(
    '/auth/passkeys/options',
    { method: 'POST', body: { intent: 'authenticate', ...(principalId ? { principalId } : {}), ...(credentialId ? { credentialId } : {}) } },
  );
  const options = {
    ...data.options,
    extensions: { ...data.options.extensions, prf: { eval: { first: seed } } },
  };
  const credential = await startAuthentication({ optionsJSON: options });
  return { challengeId: data.challengeId, credential, secret: prf(credential) };
}
// Signs in with a passkey and keeps the private key it opens. The reason says why it opened none: this passkey or
// browser cannot give the secret that opens it, or the private key is not wrapped for this passkey.
export async function authenticate(principalId?: string, credentialId?: string, wrapping?: IdentityKeysValue) {
  const proof = await assertion(principalId, credentialId);
  const result = await api<Verified>('/auth/passkeys/verify', {
    method: 'POST',
    body: { challengeId: proof.challengeId, credential: verificationCredential(proof.credential) },
  });
  let reason: string | null = null;
  if (!proof.secret) reason = 'key_unsupported';
  else if (result.wrappedKey) {
    const unwrapped = await unwrap(result.wrappedKey, proof.secret, result.principalId).catch(() => {
      throw new ApiFailure('key_unavailable');
    });
    const keys = IdentityKeys.safeParse(unwrapped);
    if (!keys.success) throw new ApiFailure('key_unavailable');
    if (!matchesPublicKey(keys.data, result.publicKey)) throw new ApiFailure('encryption_key_changed');
    await keep(result.principalId, keys.data);
  } else if (!result.publicKey || wrapping) {
    if (wrapping && result.publicKey && !matchesPublicKey(wrapping, result.publicKey))
      throw new ApiFailure('encryption_key_changed');
    // A principal without a key gets its first one, held by this passkey.
    const keys = wrapping ?? await newIdentityKeys();
    await api(`/principals/${result.principalId}/credentials/${result.credentialId}/wrap`, {
      method: 'PUT',
      body: { wrappedKey: await wrap(keys, proof.secret, result.principalId), publicKey: publicPart(keys.encryption) },
    });
    await keep(result.principalId, keys);
  } else reason = 'wrapped_key_required';
  return { ...result, encrypted: !!(await getKey(result.principalId)), reason };
}
// Opens the principal's private key with one of its passkeys that holds it, for this browser to keep, or says why
// it could not.
export async function openKeys(id: string) {
  const { reason } = await authenticate(id);
  if (reason) throw new ApiFailure(reason);
}
// An operation the user started calls this before it uses the private key, so that one of the principal's passkeys
// opens it when this browser does not hold it. Opening a page or work in the background never asks for a passkey.
export async function requireKeys(id?: string) {
  const principalId = id ?? (await session()).principal?.id;
  if (!principalId) throw new ApiFailure('unauthenticated');
  if (!(await getIdentity(principalId))) await openKeys(principalId);
}
// The private keys themselves, to wrap them for another passkey or an API key. They stay readable only in the page
// where a passkey opened them, so a passkey that holds them is asked for otherwise.
async function privateKeys(principal: Pick<PrincipalView, 'id' | 'publicKey'>) {
  const kept = unlocked.get(principal.id);
  if (kept && matchesPublicKey(kept, principal.publicKey)) return kept;
  await openKeys(principal.id);
  const keys = unlocked.get(principal.id);
  if (!keys || !matchesPublicKey(keys, principal.publicKey)) throw new ApiFailure('encryption_key_changed');
  return keys;
}
export async function registerPasskey(name: string, principal?: Pick<PrincipalView, 'id' | 'publicKey'>) {
  const existing = principal?.publicKey ? await privateKeys(principal) : undefined;
  const data = await api<{
    challengeId: string;
    principalId: string;
    options: PublicKeyCredentialCreationOptionsJSON;
  }>('/auth/passkeys/options', {
    method: 'POST',
    body: { intent: 'register', name, ...(principal ? { principalId: principal.id } : {}) },
  });
  const credential = await startRegistration({
    optionsJSON: {
      ...data.options,
      extensions: { ...data.options.extensions, prf: { eval: { first: seed } } },
    },
  });
  const secret = prf(credential);
  const keys = secret ? existing ?? await newIdentityKeys() : null;
  const publicKey = keys ? publicPart(keys.encryption) : null;
  const wrappedKey = secret && keys ? await wrap(keys, secret, data.principalId) : undefined;
  const result = await api<Verified>('/auth/passkeys/verify', {
    method: 'POST',
    body: {
      challengeId: data.challengeId,
      credential: verificationCredential(credential),
      ...(keys ? { wrappedKey, publicKey } : {}),
    },
  });
  if (keys) await keep(result.principalId, keys);
  else if ((credential.clientExtensionResults as { prf?: { enabled?: boolean } }).prf?.enabled)
    return authenticate(result.principalId, result.credentialId, existing);
  return { ...result, encrypted: !!(await getKey(result.principalId)) };
}
// Makes a new key once the request to make it is ready: the passkey that will hold it is registered with the request,
// and becomes a way in together with the new key when the request completes.
export async function resetKeys(name: string, principalId: string) {
  const path = `/principals/${principalId}/key-reset`;
  const { options } = await api<{ options: PublicKeyCredentialCreationOptionsJSON }>(path + '/passkey/options', {
    method: 'POST', body: { name },
  });
  const credential = await startRegistration({
    optionsJSON: { ...options, extensions: { ...options.extensions, prf: { eval: { first: seed } } } },
  });
  await api(path + '/passkey', { method: 'POST', body: { credential: verificationCredential(credential) } });
  let secret = prf(credential);
  // Some passkeys give the secret only when asked with them, which needs nothing from the server.
  if (!secret && (credential.clientExtensionResults as { prf?: { enabled?: boolean } }).prf?.enabled) {
    const asked = await startAuthentication({ optionsJSON: {
      challenge: base64url(crypto.getRandomValues(new Uint8Array(32))), rpId: location.hostname, userVerification: 'required',
      allowCredentials: [{ id: credential.id, type: 'public-key' }], extensions: { prf: { eval: { first: seed } } },
    } as PublicKeyCredentialRequestOptionsJSON });
    secret = prf(asked);
  }
  if (!secret) throw new ApiFailure('key_unsupported');
  const keys = await newIdentityKeys();
  await api(path + '/complete', {
    method: 'POST', body: { publicKey: publicPart(keys.encryption), wrappedKey: await wrap(keys, secret, principalId) },
  });
  await forget(principalId);
  await keep(principalId, keys);
}
export async function issueKey(
  principal: Pick<PrincipalView, 'id' | 'publicKey'>,
  name: string,
  expiresAt: string | null,
) {
  const existing = principal.publicKey ? await privateKeys(principal) : undefined;
  // A principal without a key gets its first one, which the new API key carries, wrapped for its unlock code.
  const keys = existing ?? await newIdentityKeys();
  const unlock = crypto.getRandomValues(new Uint8Array(32));
  const issued = await api<{ credential: { id: string }; token: string }>(
    `/principals/${principal.id}/credentials`,
    { method: 'POST', body: { name, expiresAt,
      wrap: { wrappedKey: await wrap(keys, unlock, principal.id), publicKey: publicPart(keys.encryption) } } },
  );
  await keep(principal.id, keys);
  return { token: issued.token + '.' + base64url(unlock) };
}
// Another device that holds the private key lets this browser in, the way it lets in the CLI: it issues an API key
// carrying the private key and seals the key's token to this browser's one-time public key.
export type Receiving = { id: string; code: string; poll: string; url: string; expiresAt: string; privateKey: JWK };
export async function startReceiving(name: string): Promise<Receiving> {
  const device = await newEncryptionKey();
  const started = await api<Omit<Receiving, 'privateKey'>>('/auth/devices', {
    method: 'POST',
    body: { name, publicKey: device.publicKey },
  });
  return { ...started, privateKey: device.privateKey };
}
// Keeps the private key once the other device answered, and removes the API key it issued for this, which nothing
// else uses. Returns false while the other device has not answered.
export async function receiveKeys(receiving: Receiving, principalId: string) {
  const polled = await api<{ state: string; principalId: string | null; sealed: SealedContent | null }>(
    `/auth/devices/${receiving.id}?poll=${encodeURIComponent(receiving.poll)}`,
  );
  if (polled.state !== 'approved' || !polled.sealed) return false;
  if (polled.principalId !== principalId) throw new ApiFailure('another_principal');
  const [token, unlock] = decode(await open(polled.sealed, receiving.privateKey, receiving.id, 'device:' + receiving.id))
    .split('.') as [string, string];
  const asKey = async (path: string, method = 'GET') => {
    const response = await fetch('/api' + path, { method, credentials: 'omit', headers: { authorization: 'Bearer ' + token } });
    if (!response.ok) throw new ApiFailure('key_unavailable', response.status);
    return response.status === 204 ? null : response.json() as Promise<unknown>;
  };
  const current = Session.parse(await asKey('/session'));
  if (!current.wrappedKey || !current.credentialId || current.principal?.id !== principalId)
    throw new ApiFailure('key_unavailable');
  const keys = IdentityKeys.safeParse(await unwrap(current.wrappedKey, unbase64url(unlock), principalId).catch(() => null));
  if (!keys.success) throw new ApiFailure('key_unavailable');
  if (!matchesPublicKey(keys.data, current.principal.publicKey)) throw new ApiFailure('encryption_key_changed');
  await asKey(`/principals/${principalId}/credentials/${current.credentialId}`, 'DELETE');
  await keep(principalId, keys.data);
  return true;
}
// One value of an item, opened in this browser.
export async function openItemValue(id: string, name: string, principalId: string) {
  const { custodyClient } = await import('./custody');
  const client = await custodyClient(principalId);
  return (await client.itemValue((await client.read(id)).content, name)).bytes;
}
// A hidden value of an item as a file this browser saves, opened a piece at a time, so that one kept apart from its item
// in segments is never whole in memory.
export async function openItemFile(id: string, name: string, principalId: string) {
  const { custodyClient } = await import('./custody');
  const client = await custodyClient(principalId), parts: Blob[] = [];
  for await (const piece of client.pieces((await client.read(id)).content, name)) parts.push(new Blob([new Uint8Array(piece)]));
  return new Blob(parts);
}

// A principal's export as its holder keeps it: this browser opens each value sealed for the signed-in principal's key,
// and names the items whose values stay sealed.
export async function openedExport(principalId: string, signedIn: string) {
  await requireKeys(signedIn);
  const identity = await getIdentity(signedIn);
  if (!identity) throw new ApiFailure('key_locked');
  let response: Response;
  try {
    response = await fetch('/api/principals/' + principalId + '/export', { credentials: 'same-origin' });
  } catch {
    throw new ApiFailure('network', 0);
  }
  if (!response.ok) {
    const failure = (await response.json().catch(() => null)) as { error?: { code?: string } } | null;
    throw new ApiFailure(failure?.error?.code ?? 'failure', response.status);
  }
  const { custodyClient } = await import('./custody');
  const segments = (await custodyClient(signedIn)).segments;
  const parts: Blob[] = [], sealed: string[] = [];
  for (const line of (await response.text()).split('\n')) {
    if (!line) continue;
    const opened = await openExportLine(line, identity, segments);
    if (opened.sealed) sealed.push(opened.sealed);
    for await (const piece of opened.pieces) parts.push(new Blob([piece]));
    parts.push(new Blob(['\n']));
  }
  return { file: new Blob(parts, { type: 'application/x-ndjson' }), sealed };
}

export async function mergeWithPasskey() {
  const proof = await assertion();
  const result = await api<{ id: string; fromId: string; wrappedKey: string | null; publicKey: PublicEncryptionKey | null }>(
    '/account/merge/passkey',
    {
      method: 'POST',
      body: { challengeId: proof.challengeId, credential: verificationCredential(proof.credential) },
    },
  );
  if (result.wrappedKey && proof.secret)
    await keep(result.fromId, IdentityKeys.parse(await unwrap(result.wrappedKey, proof.secret, result.fromId)));
  return result;
}

export async function rekeySharing(path: string) {
  const plan = await api(path, {}, listOf(KeySharingItem));
  if (!plan.items.length) return {};
  await requireKeys();
  const { custodyClient } = await import('./custody');
  return (await custodyClient()).sharing(plan.items);
}
