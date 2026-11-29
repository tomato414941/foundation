import { useTranslation } from 'react-i18next';
import { CatalogMethod, Resource, applicationOf, listOf } from '../../../shared/contracts';
import type { CatalogConnectionMethod } from '../../../shared/contracts';
import type { OperationCall } from '../../../shared/operations';
import type { ConnectionState } from '../../../shared/connections';
import { api, formText, ApiFailure } from '../api';
import { ConnectionFields, ConnectionMethodHelp, ConnectionPreparation, connectionSettings, connectionFields } from '../connection-form';
import { Detail } from '../components';
import { connectionMethodName } from '../connection-method-labels';
import { connectionMethod } from '../../../shared/connection-methods';
import { visibleConnectionFields } from '../../../shared/connection-fields';
import { custodyClient } from '../custody';
import { connectionInitialValues } from '../connection-form';
import { defineForm } from './types';
import { loadOwner, OwnerFields } from './common';

async function load(invocation: OperationCall) {
  const connecting = invocation.name === 'connection.connect';
  const base = await loadOwner(invocation);
  const ownerId = String(invocation.input.ownerId);
  const [methods, owned, shared, connection] = await Promise.all([
    api('/connection-methods', {}, listOf(CatalogMethod)),
    connecting ? api('/principals/' + ownerId + '/resources?holding=application&limit=200', {}, listOf(Resource))
      .catch(error => { if (error instanceof ApiFailure && error.status === 403) return { items: [] }; throw error; }) : { items: [] },
    connecting ? api('/resources/shared', {}, listOf(Resource)) : { items: [] },
    connecting && invocation.input.connectionId ? api('/resources/' + invocation.input.connectionId, {}, Resource) : null,
  ]);
  const method = methods.items.find(item => item.id === invocation.input.methodId);
  const preparedFields = invocation.input.fields as Record<string, string> | undefined;
  const apps = [...new Map([...owned.items, ...shared.items].filter(item => {
    const registered = applicationOf(item);
    return !!registered && registered.methodId === invocation.input.methodId && item.permissions.includes('reveal') &&
      Object.entries(preparedFields ?? {}).every(([name, value]) => !value || registered.fields[name] === value);
  }).map(item => [item.id, item])).values()];
  const initial = connecting && connection ? connectionInitialValues(await (await custodyClient()).connection(connection.id)) : undefined;
  return { ...base, method, apps, connection, initial };
}
type Data = Awaited<ReturnType<typeof load>>;
export function connectionSubmission(input: OperationCall['input'], form: FormData, method: CatalogConnectionMethod, previous?: ConnectionState) {
  const settings = connectionSettings(method, form, previous);
  const appId = formText(form, 'appId');
  return { input: { ...input, name: input.name ?? (formText(form, 'name') || method.defaultName),
    fields: { ...(input.fields as Record<string, string> | undefined), ...visibleConnectionFields(connectionMethod(method).fields, settings.fields) },
    ...(settings.scopes ? { scopes: input.scopes ?? settings.scopes } : {}),
    ...(input.appId || (appId && appId !== 'new') ? { appId: input.appId ?? appId } : {}),
    ...(input.clientId || formText(form, 'clientId') ? { clientId: input.clientId ?? formText(form, 'clientId') } : {}) },
    material: { ...settings, clientSecret: formText(form, 'clientSecret') || undefined } };
}

export const connectionForm = defineForm({ load,
  submit: (data: Data, form: FormData) => {
    const { name, input } = data.invocation;
    if (name === 'connection.connect') {
      if (!data.method) throw new ApiFailure('invalid_input');
      return connectionSubmission(input, form, data.method);
    }
    return { input: { ...input, name: input.name ?? formText(form, 'name'),
      clientId: input.clientId || formText(form, 'clientId'),
      fields: { ...(input.fields as Record<string, string> | undefined), ...visibleConnectionFields(data.method ? connectionMethod(data.method).fields : [], connectionFields(form)) } },
      material: { clientSecret: formText(form, 'clientSecret') || undefined, fields: connectionFields(form) } };
  },
  Fields: ({ data, requestPrincipalId }: { data: Data; requestPrincipalId?: string }) => {
    const { t } = useTranslation(), { name, input } = data.invocation;
    const compact = !!requestPrincipalId && name === 'connection.connect';
    return <>
      {compact ? input.ownerId !== requestPrincipalId && <Detail label={t('owner')}>{data.owner.name}</Detail>
        : <OwnerFields data={data} name defaultName={data.method?.defaultName} />}
      {!compact && data.method && <Detail label={t('method')}>{connectionMethodName(data.method.name, t)}</Detail>}
      {(!compact || data.method?.registration.device === 'cli') && <ConnectionMethodHelp method={data.method} connecting={name === 'connection.connect'} />}
      <ConnectionFields purpose={name === 'app.save' ? 'app' : 'connection'} method={data.method}
        compact={compact}
        existing={data.connection} appMaterial={null} apps={data.apps}
        selectedAppId={typeof input.appId === 'string' ? input.appId : undefined}
        preparedFields={input.fields as Record<string, string> | undefined} preparedScopes={input.scopes as string[] | undefined}
        reusableFields={data.initial?.reusableFields}
        clientId={typeof input.clientId === 'string' && input.clientId ? input.clientId : undefined} />
      {name === 'connection.connect' && <ConnectionPreparation method={data.method} newConnection={!input.connectionId} initial={data.initial} />}
    </>;
  },
});
