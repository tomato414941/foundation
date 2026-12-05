import { Button } from './components/ui/button';
import { SelectItem } from './components/ui/select';
import { CheckboxField, InputField, TextareaField, SelectField } from './form-fields';
import { Notice } from './components';
import { useState } from 'react';
import { Form, Link, redirect, useActionData, useLoaderData, useNavigate, useNavigation } from 'react-router';
import { useTranslation } from 'react-i18next';
import type { LoaderFunctionArgs, ActionFunctionArgs } from 'react-router';
import { CatalogEntry, CatalogMethod, Resource, applicationOf, connectionOf, listOf } from '../../shared/contracts';
import type { CatalogConnectionMethod, ResourceKindName, ResourceView } from '../../shared/contracts';
import { AppMaterial } from '../../shared/connections';
import type { ConnectionState } from '../../shared/connections';
import { actionResult, api, ApiFailure, formText, jsonField, session } from './api';
import { requireKeys } from './keys';
import { operationClient, custodyClient } from './custody';
import { ConnectionFields, connectionNeedsMaterial, ConnectionMethodHelp, ConnectionPreparation, connectionFields, connectionInitialValues } from './connection-form';
import { ServiceFields } from './connection-fields';
import { ErrorNotice, JsonField, Page, Panel, SaveBar } from './components';
import { resourceKind, resourcePath, sectionFor } from './navigation';
import { useWorkspace } from './routes/workspace';
import { connectionKeyLabel, connectionMethodName } from './connection-method-labels';
import { connectionMethod } from '../../shared/connection-methods';
import { connectionSubmission } from './operation-forms/connections';
// What the form makes: an item's values, a connection to a service that an item holds, an application registered at a
// service, or one of the other kinds. An item there is says which it is; a new one is asked for with "as".
type Making = ResourceKindName | 'connection' | 'app';
function making(section: string | undefined, resource: ResourceView | null, as: string | null): Making {
  const kind = resourceKind(section);
  if (kind !== 'item') return kind;
  if (resource) return connectionOf(resource) ? 'connection' : applicationOf(resource) ? 'app' : 'item';
  return as === 'connection' ? 'connection' : as === 'application' ? 'app' : 'item';
}
export async function formLoader({ params, request }: LoaderFunctionArgs) {
  const query = new URL(request.url).searchParams;
  const id = params.id ?? query.get('connection');
  const resource = id ? await api('/resources/' + id, { signal: request.signal }, Resource) : null;
  if (resource && (resource.ownerId !== params.owner || resource.kind !== resourceKind(params.section)))
    throw new Response('Not found', { status: 404 });
  const kind = making(params.section, resource, query.get('as'));
  const ownedItems = async (holding: 'connection' | 'application') => {
    try {
      return await api(
        `/principals/${params.owner}/resources?holding=${holding}&limit=200`,
        { signal: request.signal },
        listOf(Resource),
      );
    } catch (error) {
      if (error instanceof ApiFailure && error.status === 403) return { items: [], next: null };
      throw error;
    }
  };
  const [
    catalog,
    apps,
    sessionData,
    methods,
    connections,
    shared,
  ] = await Promise.all([
    // A new item may be for a service: its form offers the services there are.
    ['connection', 'app'].includes(kind) || kind === 'item' && !resource
      ? api('/catalog', { signal: request.signal }, listOf(CatalogEntry))
      : null,
    kind === 'connection' ? ownedItems('application') : null,
    session(request),
    ['connection', 'app'].includes(kind)
      ? api('/connection-methods', { signal: request.signal }, listOf(CatalogMethod))
      : null,
    kind === 'connection' && !id ? ownedItems('connection') : null,
    kind === 'connection'
      ? api('/resources/shared', { signal: request.signal }, listOf(Resource))
      : null,
  ]);
  // The values of an item as its form shows them: an existing value is kept as stored unless edited or replaced.
  let itemValues: Array<{ name: string; originalName?: string; hidden: boolean; text: string; binary: boolean; keep: boolean }> = [];
  let appMaterial: ReturnType<typeof AppMaterial.parse> | null = null;
  let pinnedMethod: CatalogConnectionMethod | null = null;
  let connection: ReturnType<typeof connectionInitialValues> | undefined;
  // Not sealed for this identity's key, an item's value cannot be shown and is entered again; where it is used stays.
  let replaced = false;
  if (resource?.kind === 'item') {
    const client = await custodyClient(), item = await client.latest(resource.id);
    replaced = !item.opens;
    if (kind === 'app' && !replaced) appMaterial = await client.application(item.content);
    if (kind === 'connection' && replaced) {
      const methodId = connectionOf(resource)?.methodId;
      pinnedMethod = methods?.items.find(method => method.id === methodId) ?? null;
    }
    if (kind === 'connection' && !replaced) {
      const state = await client.connection(resource.id);
      pinnedMethod = methods?.items.find(method => method.id === state.methodId) ?? { ...state.method, id: state.methodId, builtin: false, availability: 'ready', defaultName: state.method.name,
        registration: { kind: connectionMethod(state.method).browserAuthorization ? 'authorization' : 'input', device: 'browser', browserExchange: 'unknown', tokenAlternatives: [] } };
      connection = connectionInitialValues(state);
    }
  }
  if (resource && kind === 'item' && resource.kind === 'item') {
    const client = await custodyClient(sessionData.principal!.id), saved = replaced ? null : await client.read(resource.id);
    // A value kept apart from the item is a file too large to show.
    itemValues = await Promise.all(resource.data.values.map(async value => {
      if (!value.hidden) return { name: value.name, originalName: value.name, hidden: false, text: value.text, binary: false, keep: true };
      const sealed = saved?.content.values.find(entry => entry.name === value.name)?.sealed;
      if (!saved || !sealed) return { name: value.name, hidden: true, text: '', binary: false, keep: false };
      if ('content' in sealed) return { name: value.name, originalName: value.name, hidden: true, text: '', binary: true, keep: true };
      try { return { name: value.name, originalName: value.name, hidden: true, text: new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(await client.value(saved.content, value.name)), binary: false, keep: true }; }
      catch { return { name: value.name, originalName: value.name, hidden: true, text: '', binary: true, keep: true }; }
    }));
  }
  return {
    kind,
    resource,
    catalog: catalog?.items ?? [],
    apps: [
      ...new Map(
        [...(apps?.items ?? []), ...(shared?.items ?? [])]
          .filter((item) => applicationOf(item))
          .map((item) => [item.id, item]),
      ).values(),
    ],
    methods: methods?.items ?? [],
    connections: [
      ...new Map(
        [...(connections?.items ?? []), ...(shared?.items ?? [])]
          .filter((item) => connectionOf(item) && item.permissions.includes('reveal'))
          .map((item) => [item.id, item]),
      ).values(),
    ],
    pinnedMethod,
    connection,
    appMaterial,
    itemValues,
    replaced,
    serviceId: query.get('service'),
    methodId: query.get('method'),
  };
}
export async function formAction({ params, request }: ActionFunctionArgs) {
  return actionResult(async () => {
    const form = await request.formData();
    const owner = params.owner!;
    const name = formText(form, 'name');
    const existing = params.id ? await api('/resources/' + params.id, {}, Resource) : null;
    // The form says what it makes, as its page was opened.
    const asked = formText(form, 'making');
    const kind = making(params.section, existing, asked === 'app' ? 'application' : asked);
    const version = Number(formText(form, 'version'));
    if (kind === 'connection') {
      await requireKeys();
      const client = await operationClient();
      const selected = (await api('/connection-methods', {}, listOf(CatalogMethod))).items.find(method => method.id === formText(form, 'methodId'));
      if (!selected) throw new ApiFailure('invalid_input');
      const methodId = selected.id;
      const connectionId = formText(form, 'connectionId');
      let previous: ConnectionState | undefined;
      if (connectionId && connectionNeedsMaterial(selected, form) && (await client.custody.latest(connectionId)).opens)
        previous = await client.custody.connection(connectionId);
      const prepared = connectionSubmission({ ownerId: owner, methodId,
        name: name || existing?.name || selected.defaultName,
        ...(connectionId ? { connectionId } : {}) }, form, selected, previous);
      const progress = await client.perform({ name: 'connection.connect', input: prepared.input }, prepared.material);
      if ('kind' in progress && progress.kind === 'saved') return redirect(resourcePath(progress.resource));
      if (!('flow' in progress)) throw new ApiFailure('invalid_input');
      return redirect('/connections/' + progress.flow.id);
    }
    let body: Record<string, unknown> = { kind, name };
    if (kind === 'item') {
      await requireKeys();
      const client = await operationClient();
      // Each value is entered as text or read from a file, which is read a segment at a time when it is large. One with
      // neither keeps what it held.
      const values: Array<{ name: string; hidden: boolean }> = [];
      const material: Array<{ name: string; value: string | Blob } | { name: string; kept: string }> = [];
      for (let index = 0; index < Number(formText(form, 'valueCount')); index++) {
        const valueName = formText(form, 'valueName:' + index), originalName = formText(form, 'valueOriginalName:' + index);
        const file = form.get('valueFile:' + index), text = form.get('valueText:' + index);
        values.push({ name: valueName, hidden: form.get('valueHidden:' + index) === 'true' });
        if (file instanceof File && file.name) material.push({ name: valueName, value: file });
        else if (form.get('valueKeep:' + index) === 'true' && originalName) material.push({ name: valueName, kept: originalName });
        else if (typeof text === 'string') material.push({ name: valueName, value: text });
      }
      const result = await client.perform({ name: 'item.save', input: { ownerId: owner, name,
        ...(existing ? { resourceId: existing.id, version } : {}), values } }, { values: material });
      if (!('kind' in result) || result.kind !== 'saved') throw new ApiFailure('invalid_input');
      return redirect(resourcePath(result.resource));
    }
    if (kind === 'app') {
      await requireKeys();
      const client = await operationClient();
      const result = await client.perform({ name: 'app.save', input: {
        ownerId: owner, name,
        ...(existing ? { resourceId: existing.id, version } : {}),
        methodId: formText(form, 'methodId'), clientId: formText(form, 'clientId'),
      } }, { clientSecret: formText(form, 'clientSecret') || undefined, fields: connectionFields(form) });
      if (!('kind' in result) || result.kind !== 'saved') throw new ApiFailure('invalid_input');
      return redirect(resourcePath(result.resource));
    } else if (kind === 'service' || kind === 'method')
      body.definition = { ...jsonField<Record<string, unknown>>(form, 'definition', {}), name };
    if (existing) {
      delete body.kind;
      delete body.methodId;
      body.version = version;
    }
    const result = await api(
      existing ? '/resources/' + existing.id : `/principals/${owner}/resources`,
      { method: existing ? 'PATCH' : 'POST', body },
      Resource,
    );
    return redirect(resourcePath(result));
  });
}
// The form starts over when what it makes or the service it is for changes, as when a service is chosen for a new item.
export default function ResourceForm() {
  const data = useLoaderData<typeof formLoader>();
  return <FormPage key={[data.kind, data.serviceId, data.methodId, data.resource?.id].join(':')} />;
}
function FormPage() {
  const data = useLoaderData<typeof formLoader>();
  const result = useActionData<typeof formAction>();
  const { principal } = useWorkspace();
  const { t } = useTranslation();
  const navigation = useNavigation(), navigate = useNavigate();
  const existing = data.resource;
  const back = existing
    ? resourcePath(existing)
    : `/p/${principal.id}/${data.kind === 'connection' || data.kind === 'app' ? 'items' : sectionFor(data.kind)}`;
  const eligibleMethods = data.methods.filter((item) => data.kind !== 'app' || connectionMethod(item).requiresApp);
  const preferred = (methods: CatalogConnectionMethod[]) =>
    methods.find(method => method.id === 'http:bearer') ??
    methods.find(method => method.registration.device === 'browser' && connectionMethod(method).browserAuthorization &&
      !connectionMethod(method).requiresApp) ??
    methods.find(method => method.registration.device === 'browser' && !connectionMethod(method).requiresApp) ??
    methods.find(method => method.registration.device === 'browser') ?? methods[0];
  const held = connectionOf(existing), registered = applicationOf(existing);
  const [serviceId, setServiceId] = useState(
    held
      ? (held.services[0]?.id ?? '')
      : registered
        ? (data.catalog.find((item) =>
            Object.values(item.methods).some((method) => method.id === registered.methodId),
          )?.id ?? '')
        : (data.serviceId ?? (data.methodId ? data.catalog.find(item =>
            Object.values(item.methods).some(method => method.id === data.methodId))?.id ?? '' : '')),
  );
  const service = data.catalog.find((item) => item.id === serviceId);
  const initialMethod = held?.methodId ?? registered?.methodId ?? data.methodId;
  const [targetId, setTargetId] = useState(service?.targets?.find(target =>
    target.methods.some(key => service.methods[key]?.id === initialMethod))?.id ?? service?.targets?.[0]?.id ?? '');
  const targets = service?.targets?.filter(target => target.methods.some(key =>
    eligibleMethods.some(method => method.id === service.methods[key]?.id))) ?? [];
  const target = targets.find(item => item.id === targetId) ?? targets[0];
  const offered = (entry: typeof service, selectedTarget?: string) =>
    entry
      ? Object.entries(entry.methods).filter(([key]) => !entry.targets?.length ||
          (entry.targets.find(item => item.id === selectedTarget) ?? entry.targets[0])?.methods.includes(key)).flatMap(([, method]) =>
          eligibleMethods.filter((item) => item.id === method.id),
        )
      : eligibleMethods.filter(method => !data.catalog.some(item =>
          Object.values(item.methods).some(candidate => candidate.id === method.id)));
  const methods = offered(service, target?.id);
  const [methodId, setMethodId] = useState(
    held?.methodId ?? registered?.methodId ?? data.methodId ?? preferred(methods)?.id ?? '',
  );
  const method = eligibleMethods.find((item) => item.id === methodId) ?? data.pinnedMethod ?? undefined;
  const [values, setValues] = useState(() => (data.itemValues.length ? data.itemValues
    : [{ name: 'value', hidden: true, text: '', binary: false, keep: false }]).map((value, key) => ({
      ...value,
      initialText: value.text.replace(/\r\n?/g, '\n'),
      key,
    })));
  const matchingApps = data.apps.filter(
    (item) => applicationOf(item)?.methodId === methodId && item.permissions.includes('reveal'),
  );
  const existingConnections = data.connections.filter(
    (item) => connectionOf(item)?.methodId === methodId,
  );
  const methodUnavailable =
    data.kind === 'connection' &&
    (!method ||
      method.availability === 'unavailable');
  // Client credentials are entered with the connection itself, so only an application approved in a browser can be missing.
  const appMissing = data.kind === 'connection' && !!method && connectionMethod(method).requiresApp &&
    connectionMethod(method).browserAuthorization && matchingApps.length === 0;
  const nameField = (
    <InputField
      name="name"
      label={t('name')}
      defaultValue={existing?.name ?? ''}
      required={data.kind !== 'connection' || !service}
      maxLength={200}
    />
  );
  const keyLabel = held && method?.kind === 'token' && method.id === held.methodId
    ? connectionKeyLabel(held.methodName) : undefined;
  const keyTitle = keyLabel ? t('changeConnectionKey', { keyName: t(keyLabel) }) : undefined;
  if (keyTitle && existing && method?.kind === 'token' && !methodUnavailable && service && methods.length === 1 && targets.length <= 1 &&
      method.config.fields.length === 1 && method.config.fields[0]?.secret) return (
    <Page title={keyTitle} narrow back={{ to: back, label: existing.name }}>
      <ErrorNotice error={result && 'error' in result ? result.error : null} />
      {data.replaced && <Notice tone="warning">{t('errors.not_sealed_for_key')}</Notice>}
      <Form method="post" className="grid gap-4">
        <input type="hidden" name="connectionId" value={existing.id} />
        <input type="hidden" name="making" value={data.kind} />
        <input type="hidden" name="methodId" value={method.id} />
        <ServiceFields method={method} fields={method.config.fields} existing={existing} appMaterial={null}
          reusableFields={data.connection?.reusableFields} />
        <details className="border-t pt-3 text-sm">
          <summary className="w-fit cursor-pointer text-muted-foreground">{t('rename')}</summary>
          <div className="mt-3">{nameField}</div>
        </details>
        <SaveBar back={back} />
      </Form>
    </Page>
  );
  return (
    <Page
      title={
        existing && data.kind === 'connection'
          ? (keyTitle ?? t('reconnect')) + ' — ' + existing.name
          : t(
              existing ? 'editItem' : 'newItem',
              existing ? { name: existing.name } : { kind: t('singular.' + data.kind) },
            )
      }
      narrow
    >
      <ErrorNotice error={result && 'error' in result ? result.error : null} />
      {data.replaced && <Notice tone="warning">{t(data.kind === 'connection' ? 'errors.not_sealed_for_key' : 'valueReplaced')}</Notice>}
      <Form method="post" encType="multipart/form-data">
        <div className="flex min-w-0 flex-col gap-6">
          <input type="hidden" name="version" value={existing?.version ?? ''} />
          <input type="hidden" name="making" value={data.kind} />
          {existing && held && (
            <input type="hidden" name="connectionId" value={existing.id} />
          )}
            <>
              {data.kind === 'item' && !existing && (
                <SelectField label={t('service')} value="values" onValueChange={(value) => {
                  if (value !== 'values') navigate('?as=connection' + (value === 'none' ? '' : '&service=' + encodeURIComponent(value)));
                }}>
                  <SelectItem value="values">{t('anyValues')}</SelectItem>
                  <SelectItem value="none">{t('noService')}</SelectItem>
                  {data.catalog.map((item) => <SelectItem key={item.id} value={item.id}>{item.name}</SelectItem>)}
                </SelectField>
              )}
              {nameField}
              {data.kind === 'item' && (
                <Panel title={t('values')}>
                  <input type="hidden" name="valueCount" value={values.length} />
                  <p className="text-sm leading-relaxed text-muted-foreground">{t('valueHiddenHelp')}</p>
                  {values.map((value, index) => (
                    <fieldset key={value.key} className="grid min-w-0 gap-4 border-t pt-4">
                      <input type="hidden" name={'valueKeep:' + index} value={String(value.keep)} />
                      {value.originalName && <input type="hidden" name={'valueOriginalName:' + index} value={value.originalName} />}
                      <InputField name={'valueName:' + index} label={t('valueName')} defaultValue={value.name}
                        readOnly={value.binary} required maxLength={100} autoComplete="off" />
                      {value.binary
                        ? <p className="text-sm leading-relaxed text-muted-foreground">{t('valueNotText')}</p>
                        : <TextareaField name={'valueText:' + index} label={t('value')} defaultValue={value.text}
                            autoComplete="off" rows={3} spellCheck={false}
                            onChange={event => {
                              const next = Boolean(value.originalName) && event.currentTarget.value === value.initialText;
                              if (next !== value.keep) setValues(current => current.map(entry => entry.key === value.key ? { ...entry, keep: next } : entry));
                            }} />}
                      <InputField type="file" name={'valueFile:' + index} label={t('valueFile')} />
                      <input type="hidden" name={'valueHidden:' + index} value={String(value.hidden)} />
                      <CheckboxField label={t('valueHidden')} checked={value.hidden}
                        onCheckedChange={checked => setValues(values.map(entry => entry.key === value.key
                          ? { ...entry, hidden: checked === true } : entry))} />
                      {values.length > 1 && (
                        <div>
                          <Button type="button" variant="ghost" onClick={() => setValues(values.filter(entry => entry.key !== value.key))}>
                            {t('removeValue')}
                          </Button>
                        </div>
                      )}
                    </fieldset>
                  ))}
                  <div className="border-t pt-4">
                    <Button type="button" variant="outline" disabled={values.length >= 32}
                      onClick={() => setValues([...values, { name: '', hidden: true, text: '', initialText: '', binary: false, keep: false,
                        key: Math.max(...values.map(entry => entry.key)) + 1 }])}>
                      {t('addValue')}
                    </Button>
                  </div>
                </Panel>
              )}
              {['connection', 'app'].includes(data.kind) && (
                <Panel>
                  <SelectField
                    label={t('service')}
                    value={serviceId || 'none'}
                    disabled={!!existing && !(held && !held.services.length)}
                    onValueChange={(value) => {
                      // Without a service, the item keeps the values entered for it as they are.
                      if (value === 'values') return void navigate(`/p/${principal.id}/items/new`);
                      const selectedId = value === 'none' ? '' : value;
                      setServiceId(selectedId);
                      const next = data.catalog.find((item) => item.id === selectedId);
                      const nextTarget = next?.targets?.find(target => target.methods.some(key =>
                        eligibleMethods.some(method => method.id === next.methods[key]?.id)));
                      setTargetId(nextTarget?.id ?? '');
                      setMethodId(preferred(offered(next, nextTarget?.id))?.id ?? '');
                    }}
                  >
                    {data.kind === 'connection' && !existing && <SelectItem value="values">{t('anyValues')}</SelectItem>}
                    <SelectItem value="none">{t('noService')}</SelectItem>
                    {data.catalog
                      .filter(
                        (item) =>
                          data.kind !== 'app' ||
                          Object.values(item.methods).some((method) => connectionMethod(method).application !== 'none'),
                      )
                      .map((item) => (
                        <SelectItem key={item.id} value={item.id}>
                          {item.name}
                        </SelectItem>
                      ))}
                  </SelectField>
                  {targets.length > 1 && <SelectField label={t('serviceTarget')}
                    value={target?.id ?? ''} disabled={!!existing && data.kind !== 'connection'}
                    onValueChange={value => {
                      setTargetId(value);
                      setMethodId(preferred(offered(service, value))?.id ?? '');
                    }}>
                    {targets.map(item => <SelectItem key={item.id} value={item.id}>{item.name}</SelectItem>)}
                  </SelectField>}
                  <SelectField
                    key={serviceId + ':' + (target?.id ?? '')}
                    name="methodId"
                    label={t('method')}
                    value={methodId}
                    disabled={!!existing && data.kind !== 'connection'}
                    onValueChange={(value) => setMethodId(value)}
                  >
                    {(existing && data.kind === 'app' && method ? [method] : [...methods, ...(data.pinnedMethod && !methods.some(item => item.id === data.pinnedMethod?.id) ? [data.pinnedMethod] : [])]).map((item) => (
                      <SelectItem key={item.id} value={item.id}>
                        {connectionMethodName(item.name, t, service?.name)}
                      </SelectItem>
                    ))}
                  </SelectField>
                  {existing && <input type="hidden" name="methodId" value={methodId} />}
                  <ConnectionMethodHelp method={method} connecting={data.kind === 'connection'} />
                  {!existing && !!existingConnections.length && (
                    <Notice tone={'info'}>
                      <p className="leading-relaxed text-sm">{t('existingConnections')}</p>
                      {existingConnections.map((item) => (
                        <Button key={item.id} variant="ghost" asChild>
                          <Link to={resourcePath(item)}>{item.name}</Link>
                        </Button>
                      ))}
                    </Notice>
                  )}
                  {methodUnavailable && (
                    <Notice tone={'info'}>
                      {t(
                        method?.availability === 'app-required' ? 'appRequired' : 'methodUnavailable',
                      )}
                    </Notice>
                  )}
                  <ConnectionFields key={methodId} purpose={data.kind === 'app' ? 'app' : 'connection'}
                    method={method} existing={existing} appMaterial={data.appMaterial} apps={matchingApps} reusableFields={data.connection?.reusableFields}
                    appSetupUrl={method ? `/p/${principal.id}/items/new?as=application&method=${encodeURIComponent(method.id)}&service=${encodeURIComponent(serviceId)}` : undefined} />
                </Panel>
              )}
              <ConnectionPreparation method={data.kind === 'connection' ? method : undefined}
                initial={data.connection} newConnection={data.kind === 'connection' && !existing}
                />
              {(data.kind === 'service' || data.kind === 'method') && (
                <JsonField
                  name="definition"
                  label={t('definition')}
                  rows={15}
                  value={
                    existing?.kind === 'service' || existing?.kind === 'method'
                      ? existing.data
                      : data.kind === 'method'
                        ? {
                            kind: 'token',
                            config: {
                              fields: [
                                { name: 'token', label: 'API key', secret: true, required: true },
                              ],
                              outputs: { API_KEY: '/token' },
                            },
                          }
                        : {
                            methods: {},
                          }
                  }
                />
              )}
            </>
          {!methodUnavailable && !appMissing && (
            <SaveBar
              back={back}
              label={
                data.kind === 'connection'
                  ? keyTitle ? 'save' : 'connect'
                  : existing
                    ? 'save'
                    : 'create'
              }
              busy={navigation.state === 'submitting'}
            />
          )}
        </div>
      </Form>
    </Page>
  );
}
