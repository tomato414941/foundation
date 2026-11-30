import { z } from 'zod';
import { JsonObject } from './contracts.js';
import type { ConnectionState } from './connections.js';
import { awsAuthorization, awsConnectionInfo, stableAwsArn } from './aws.js';

const commonFacts = new Set(['format', 'generation', 'methodId', 'method', 'appId', 'appGeneration', 'account',
  'accountId', 'accountVerified', 'scopes', 'scopesStatus', 'outputs', 'state', 'methodKind']);
const extensions = JsonObject.refine(value => Object.keys(value).every(key => !commonFacts.has(key)),
  'Keep method-specific facts separate from common facts.');

// Providers expose observations, not credentials.
export const ConnectionFacts = z.object({
  accountId: z.string().max(2000).nullable(), accountVerified: z.boolean(),
  scopes: z.array(z.string().max(1000)).max(200), scopesStatus: z.enum(['unknown', 'requested', 'reported']),
  authorization: extensions, details: extensions,
}).strict();
export type ConnectionFactValues = z.infer<typeof ConnectionFacts>;

function oauthConnectionFacts(state: ConnectionState): ConnectionFactValues {
  if (state.method.kind !== 'oauth') throw new Error('Use OAuth connection material.');
  const requestedScopes = 'requestedScopes' in state ? state.requestedScopes : undefined;
  return ConnectionFacts.parse({ accountId: state.oauth?.account ?? '',
    accountVerified: state.oauth?.accountVerified ?? false, scopes: requestedScopes ?? state.oauth?.scopes ?? [],
    scopesStatus: requestedScopes ? 'requested' : state.oauth?.scopesStatus ?? 'unknown', authorization: {}, details: {} });
}
function ovhConnectionFacts(state: ConnectionState): ConnectionFactValues {
  if (state.method.kind !== 'ovh') throw new Error('Use OVH connection material.');
  const scopes = 'requestedScopes' in state ? state.requestedScopes : undefined;
  return ConnectionFacts.parse({ accountId: null, accountVerified: false,
    scopes: scopes ?? [], scopesStatus: scopes ? 'requested' : 'unknown', authorization: {}, details: {} });
}
function awsConnectionFacts(state: ConnectionState): ConnectionFactValues {
  if (state.method.kind !== 'aws' || !state.aws) throw new Error('Use AWS connection material.');
  return ConnectionFacts.parse({ accountId: state.aws.identity ? stableAwsArn(state.aws.identity.arn) : null,
    accountVerified: Boolean(state.aws.identity),
    scopes: [], scopesStatus: 'unknown', authorization: { aws: awsAuthorization(state.aws) },
    details: { aws: awsConnectionInfo(state.aws) } });
}
// What is entered for a method is the values of its item: there is nothing Foundation observes of it.
export function connectionFacts(state: ConnectionState): ConnectionFactValues {
  const { kind } = state.method;
  if (kind === 'oauth') return oauthConnectionFacts(state);
  if (kind === 'aws') return awsConnectionFacts(state);
  if (kind === 'ovh') return ovhConnectionFacts(state);
  throw new Error('Keep what is entered for this method as the values of its item.');
}
