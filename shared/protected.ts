// The resource kinds whose content is sealed: an item's hidden values, a connection's tokens, and an application's
// credentials.
export const ProtectedKinds = ['item', 'connection', 'app'] as const;
export type ProtectedKindName = (typeof ProtectedKinds)[number];
export const isProtected = (kind: string): kind is ProtectedKindName => (ProtectedKinds as readonly string[]).includes(kind);
