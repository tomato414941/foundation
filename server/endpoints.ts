import type { FastifyInstance } from 'fastify';

// What each endpoint of the API does, in one line, by the method and path it is registered with. Foundation answers
// with these to whoever asks which paths exist, so the server does not start while a route has no line here or a line
// here has no route.
const summaries: Record<string, string> = {
  'GET /api/endpoints': 'List the endpoints, as here',
  'GET /api/openapi.json': 'Every endpoint with the full schemas of what it takes and returns (large)',
  'GET /api/release': 'The release this server runs, and the CLI version it was released with',
  'GET /api/session': 'Who is signed in, and the principals they may read',

  'POST /api/auth/enroll': 'Register a machine as a new principal',
  'POST /api/auth/signout': 'Sign out',
  'POST /api/auth/email': 'Start signing in by email',
  'GET /api/auth/email': 'The email sign-in this browser is waiting on',
  'POST /api/auth/email/verify': 'Finish signing in by email, with the code from the message',
  'POST /api/auth/email/register': 'Create an account for a verified email address',
  'POST /api/auth/passkeys/options': 'Start registering a passkey or signing in with one',
  'POST /api/auth/passkeys/verify': 'Finish registering a passkey or signing in with one',
  'POST /api/auth/devices': 'Start signing a machine in, to be approved in a browser',
  'GET /api/auth/devices/:id': 'Show a machine sign-in and whether it was approved',
  'POST /api/auth/devices/:id/approve': 'Approve a machine sign-in, with the code the machine shows',
  'POST /api/auth/devices/:id/complete': 'Hand the approved machine its keys, sealed for it',

  'GET /api/principals': 'List yourself and the principals you act as or serve as a delegate for',
  'GET /api/principals/:id': 'Show a principal',
  'PATCH /api/principals/:id': 'Rename a principal',
  'DELETE /api/principals/:id': 'Remove a principal',
  'POST /api/principals/:id/principals': 'Create a principal that this one owns',
  'POST /api/principals/:id/transfer': 'Transfer a principal to another owner',
  'GET /api/principals/:id/transfer-recipients': 'Whom what a principal holds must be sealed for to transfer it to another (to)',
  'GET /api/principals/:id/recipients': 'Whom what a principal holds is sealed for',
  'GET /api/principals/:id/reprotection': 'What a principal holds that is still to be sealed for those let in since',
  'GET /api/principals/:id/audit': 'List what was done to a principal and what it holds',
  'GET /api/principals/:id/export': 'Everything a principal keeps, as lines of JSON with the values sealed',
  'GET /api/principals/:id/settings': "Show a principal's integration settings",
  'PUT /api/principals/:id/settings': "Change a principal's integration settings",
  'GET /api/identities/:id': "Show a principal's name and public key",

  'GET /api/principals/:id/credentials': "List a principal's ways to sign in",
  'POST /api/principals/:id/credentials': 'Issue a sign-in key for a principal',
  'PATCH /api/principals/:id/credentials/:credentialId': 'Rename a way to sign in',
  'DELETE /api/principals/:id/credentials/:credentialId': 'Remove a way to sign in',
  'PUT /api/principals/:id/credentials/:credentialId/wrap': 'Save the private keys wrapped for a way to sign in',
  'POST /api/principals/:id/key-reset': 'Ask for new keys after every copy of the private key was lost',
  'DELETE /api/principals/:id/key-reset': 'Cancel a key reset',
  'POST /api/principals/:id/key-reset/passkey/options': 'Start registering the passkey that will hold the new keys',
  'POST /api/principals/:id/key-reset/passkey': 'Register the passkey that will hold the new keys',
  'POST /api/principals/:id/key-reset/complete': 'Complete a key reset with the new keys',

  'GET /api/principals/:id/resources':
    'List the resources a principal holds; narrow with kind, with query, a part of the name, and with holding=connection for the items that hold connections',
  'GET /api/resources/shared': 'List the resources others hold and let you read',
  'GET /api/resources/:id': 'Show one resource, without its hidden values',
  'PATCH /api/resources/:id': 'Rename or change a resource',
  'DELETE /api/resources/:id': 'Delete a resource',
  'POST /api/resources/:id/transfer': 'Transfer an item directly to another principal you control',
  'GET /api/resources/:id/recipients': 'Whom a sealed resource is sealed for',
  'GET /api/resources/:id/custody': 'The sealed values of an item',
  'PUT /api/resources/:id/custody': 'Save the sealed values of an item',
  'POST /api/contents': 'Start the content of a value too large for its item to carry, kept apart from it',
  'PUT /api/contents/:id/segments/:index': 'Put the next encrypted segment of a content, in order',
  'DELETE /api/contents/:id': 'Cancel an upload that has not been saved to an item',
  'GET /api/contents/:id/segments/:index': 'Read an encrypted segment of a value kept apart from its item',

  'GET /api/catalog': 'List the services Foundation connects',
  'GET /api/connection-methods': 'List the ways services are connected, with the outputs each gives',
  'GET /api/connections/:id/method': 'Show the way the connection an item holds was made',
  'GET /api/connections/:id/shares/:principalId/recipients': 'Whom a connection must be sealed for to share it with a principal',
  'PUT /api/connections/:id/shares/:principalId': 'Share a connection with a principal, sealed for them',
  'PUT /api/connections/:id/token': "Save a connection's renewed token",
  'GET /api/connections/:id/operation': "Show a connection's renewal under way, if any",
  'POST /api/connection-operations': "Prepare to renew a connection's token",
  'POST /api/connection-operations/:id/dispatch': 'Mark a renewal as sent to the service',
  'POST /api/connection-operations/:id/commit': 'Save the token a renewal returned',
  'POST /api/connection-operations/:id/uncertain': 'Mark a renewal whose result is unknown',
  'POST /api/connection-operations/:id/refused': 'Mark a renewal the service refused',
  'POST /api/connection-operations/:id/abort': 'Give up a renewal before it is sent',
  'POST /api/oauth/relays': 'Register an OAuth authorization whose answer Foundation relays',
  'GET /api/oauth/relays/:id': 'The answer an OAuth authorization gave, sealed for whoever started it',

  'GET /api/relations': 'List the relations onto an object or from a subject, such as who is whose delegate',
  'POST /api/relations': 'Draw a relation, such as making a principal the delegate of another',
  'DELETE /api/relations': 'Erase a relation',

  'GET /api/requests': 'List the requests you made and those you may answer',
  'POST /api/requests': 'Ask another principal to make an operation',
  'GET /api/requests/:id': 'Show a request and its answer',
  'POST /api/requests/:id/approve': 'Approve a request',
  'POST /api/requests/:id/decline': 'Decline a request',
  'POST /api/requests/:id/withdraw': 'Withdraw a request you made',

  'GET /api/transfers': 'List transfers you proposed or received',
  'POST /api/transfers': 'Propose transferring an item or principal to another owner',
  'GET /api/transfers/:id': 'Show a transfer and its current state',
  'POST /api/transfers/:id/accept': 'Accept a pending transfer',
  'POST /api/transfers/:id/decline': 'Decline a transfer',
  'POST /api/transfers/:id/cancel': 'Cancel a transfer you proposed',
  'GET /api/transfers/:id/recipients': 'Whom an accepted transfer must be sealed for to complete it',
  'POST /api/transfers/:id/complete': 'Complete an accepted transfer with re-sealed content',

  'GET /api/operation-kinds': 'List the operations that can be made by name, with the input each takes',
  'POST /api/operations': 'Make an operation by name',
  'POST /api/operations/review': 'The input an operation would be made with, before it is made',
  'GET /api/operations': 'List the operations you made',
  'GET /api/principals/:id/operations': 'List the operations made for a principal',
  'GET /api/operations/:id': 'Show an operation and its result',
  'PATCH /api/operations/:id': 'Fill in what a stopped operation still needs',
  'POST /api/operations/:id/perform': 'Go on with a stopped operation',
  'POST /api/operations/:id/cancel': 'Cancel a stopped operation',
  'PUT /api/operations/:id/continuation': 'Record where the progress of an operation is kept',
  'GET /api/operation-continuations/:id': 'The progress of an operation, sealed for whoever started it',
  'PUT /api/operation-continuations/:id': 'Save the progress of an operation, sealed for whoever started it',
};
const methods = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];

// Notes the API's routes as they are registered. The function it returns gives the list as text, one endpoint to a line.
export function endpoints(app: Pick<FastifyInstance, 'addHook'>) {
  const registered = new Set<string>();
  app.addHook('onRoute', route => {
    if (!route.url.startsWith('/api/')) return;
    for (const method of [route.method].flat()) if (methods.includes(method)) registered.add(method + ' ' + route.url);
  });
  return () => {
    const unexplained = [...registered].filter(endpoint => !(endpoint in summaries)),
      gone = Object.keys(summaries).filter(endpoint => !registered.has(endpoint));
    if (unexplained.length || gone.length)
      throw new Error('Say what each endpoint does in server/endpoints.ts. Without a line: ' + (unexplained.join(', ') || 'none') +
        '. Lines without a route: ' + (gone.join(', ') || 'none') + '.');
    const lines = [...registered].map(endpoint => {
      const [method, path] = endpoint.split(' ') as [string, string];
      return { method, path, summary: summaries[endpoint]! };
    }).sort((a, b) => a.path.localeCompare(b.path) || methods.indexOf(a.method) - methods.indexOf(b.method));
    return 'Each line is a method, a path and what it does. A part of a path that begins with a colon stands for an ID.\n\n' +
      lines.map(line => (line.method + ' ' + line.path).padEnd(58) + '  ' + line.summary).join('\n') + '\n';
  };
}
