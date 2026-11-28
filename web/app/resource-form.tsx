import { Button } from './components/ui/button';
import { SelectItem } from './components/ui/select';
import { CheckboxField, InputField, TextareaField, SelectField } from './form-fields';
import { Notice } from './components';
import { useState } from 'react';
import { Form, Link, redirect, useActionData, useLoaderData, useNavigation } from 'react-router';
import { useTranslation } from 'react-i18next';
import type { LoaderFunctionArgs, ActionFunctionArgs } from 'react-router';
import { CatalogEntry, CatalogMethod, Resource, listOf } from '../../shared/contracts';
import type { CatalogConnectionMethod } from '../../shared/contracts';
import { decode } from '../../shared/encryption';
import { AppMaterial } from '../../shared/connections';
import type { ConnectionState } from '../../shared/connections';
import { isProtected } from '../../shared/protected';
import { actionResult, api, ApiFailure, formText, jsonField, session, upload } from './api';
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
export async function formLoader({ params, request }: LoaderFunctionArgs) {
  const kind = resourceKind(params.section);
  const query = new URL(request.url).searchParams;
  const id = params.id ?? query.get('connection');
  const ownedItems = async (resourceKind: string) => {
    try {
      return await api(
        `/principals/${params.owner}/resources?kind=${resourceKind}&limit=200`,
        { signal: request.signal },
        listOf(Resource),
      );
    } catch (error) {
      if (error instanceof ApiFailure && error.status === 403) return { items: [], next: null };
      throw error;
    }
  };
  const [
    resource,
    catalog,
    apps,
    sessionData,
    methods,
    connections,
    shared,
  ] = await Promise.all([
    id ? api('/resources/' + id, { signal: request.signal }, Resource) : null,
    ['connection', 'app'].includes(kind)
      ? api('/catalog', { signal: request.signal }, listOf(CatalogEntry))
      : null,
    kind === 'connection' ? ownedItems('app') : null,
    session(request),
    ['connection', 'app'].includes(kind)
      ? api('/connection-methods', { signal: request.signal }, listOf(CatalogMethod))
      : null,
    kind === 'connection' && !id ? ownedItems('connection') : null,
    kind === 'connection'
      ? api('/resources/shared', { signal: request.signal }, listOf(Resource))
      : null,
  ]);
  if (resource && (resource.ownerId !== params.owner || resource.kind !== kind))
    throw new Response('Not found', { status: 404 });
  // The values of an item as its form shows them: a hidden one that is not text is kept as it is unless replaced.
  let itemValues: Array<{ name: string; hidden: boolean; text: string; binary: boolean }> = [];
  let appMaterial: ReturnType<typeof AppMaterial.parse> | null = null;
  let pinnedMethod: CatalogConnectionMethod | null = null;
  let connection: ReturnType<typeof connectionInitialValues> | undefined;
  // Not sealed for this identity's key, an item's value cannot be shown and is entered again; where it is used stays.
  let replaced = false;
  if (resource && isProtected(resource.kind)) {
    const client = await custodyClient(), item = await client.latest(resource.id);
    replaced = !item.opens;
    if (resource.kind === 'app' && !replaced) appMaterial = AppMaterial.parse(JSON.parse(decode(await client.reveal(resource.id))));
    if (resource.kind === 'connection' && replaced) {
      const methodId = resource.data.methodId;
      pinnedMethod = methods?.items.find(method => method.id === methodId) ?? null;
    }
    if (resource.kind === 'connection' && !replaced) {
      const state = await client.connection(resource.id);
      pinnedMethod = methods?.items.find(method => method.id === state.methodId) ?? { ...state.method, id: state.methodId, builtin: false, availability: 'ready', defaultName: state.method.name,
        registration: { kind: connectionMethod(state.method).browserAuthorization ? 'authorization' : 'input', device: 'browser', browserExchange: 'unknown', tokenAlternatives: [] } };
      connection = connectionInitialValues(state);
    }
  }
  if (resource?.kind === 'item') {
    const client = await custodyClient(sessionData.principal!.id);
    const opened = replaced ? [] : await client.values((await client.read(resource.id)).content);
    itemValues = resource.data.values.map(value => {
      const held = opened.find(entry => entry.name === value.name);
      if (!value.hidden) return { name: value.name, hidden: false, text: value.text, binary: false };
      if (!held?.hidden) return { name: value.name, hidden: true, text: '', binary: false };
      try { return { name: value.name, hidden: true, text: new TextDecoder('utf-8', { fatal: true }).decode(held.bytes), binary: false }; }
      catch { return { name: value.name, hidden: true, text: '', binary: true }; }
    });
  }
  return {
    kind,
    resource,
    catalog: catalog?.items ?? [],
    apps: [
      ...new Map(
        [...(apps?.items ?? []), ...(shared?.items ?? [])]
          .filter((item) => item.kind === 'app')
          .map((item) => [item.id, item]),
      ).values(),
    ],
    methods: methods?.items ?? [],
    connections: [
      ...new Map(
        [...(connections?.items ?? []), ...(shared?.items ?? [])]
          .filter((item) => item.kind === 'connection' && item.permissions.includes('reveal'))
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
    const kind = resourceKind(params.section);
    const owner = params.owner!;
    const name = formText(form, 'name');
    const back = `/p/${owner}/${params.section}`;
    const existing = params.id ? await api('/resources/' + params.id, {}, Resource) : null;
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
    if (kind === 'object') {
      const file = form.get('file');
      if (!(file instanceof File) || !file.name) throw new ApiFailure('invalid_input');
      const item = await upload(
        owner,
        file,
        name || file.name,
        existing ? { id: existing.id, version } : undefined,
      );
      return redirect(back + '/' + item.id);
    }
    let body: Record<string, unknown> = { kind, name };
    if (kind === 'item') {
      await requireKeys();
      const client = await operationClient();
      // Each value is entered as text or read from a file. One with neither keeps what it held.
      const values: Array<{ name: string; hidden: boolean }> = [], material: Array<{ name: string; value: string | Uint8Array }> = [];
      for (let index = 0; index < Number(formText(form, 'valueCount')); index++) {
        const valueName = formText(form, 'valueName:' + index), file = form.get('valueFile:' + index), text = form.get('valueText:' + index);
        values.push({ name: valueName, hidden: form.get('valueHidden:' + index) === 'true' });
        if (file instanceof File && file.name) material.push({ name: valueName, value: new Uint8Array(await file.arrayBuffer()) });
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
export default function ResourceForm() {
  const data = useLoaderData<typeof formLoader>();
  const result = useActionData<typeof formAction>();
  const { principal, session: sessionData } = useWorkspace();
  const { t } = useTranslation();
  const navigation = useNavigation();
  const existing = data.resource;
  const back = existing
    ? resourcePath(existing)
    : `/p/${principal.id}/${sectionFor(data.kind)}`;
  const eligibleMethods = data.methods.filter((item) => data.kind !== 'app' || connectionMethod(item).requiresApp);
  const preferred = (methods: CatalogConnectionMethod[]) =>
    methods.find(method => method.id === 'http:bearer') ??
    methods.find(method => method.registration.device === 'browser' && connectionMethod(method).browserAuthorization &&
      !connectionMethod(method).requiresApp) ??
    methods.find(method => method.registration.device === 'browser' && !connectionMethod(method).requiresApp) ??
    methods.find(method => method.registration.device === 'browser') ?? methods[0];
  const [serviceId, setServiceId] = useState(
    existing?.kind === 'connection'
      ? (existing.data.services[0]?.id ?? '')
      : existing?.kind === 'app'
        ? (data.catalog.find((item) =>
            Object.values(item.methods).some((method) => method.id === existing.data.methodId),
          )?.id ?? '')
        : (data.serviceId ?? (data.methodId ? data.catalog.find(item =>
            Object.values(item.methods).some(method => method.id === data.methodId))?.id ?? '' : '')),
  );
  const service = data.catalog.find((item) => item.id === serviceId);
  const initialMethod = existing && (existing.kind === 'connection' || existing.kind === 'app')
    ? existing.data.methodId : data.methodId;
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
    existing && (existing.kind === 'connection' || existing.kind === 'app')
      ? existing.data.methodId
      : (data.methodId ?? preferred(methods)?.id ?? ''),
  );
  const method = eligibleMethods.find((item) => item.id === methodId) ?? data.pinnedMethod ?? undefined;
  const [fileName, setFileName] = useState('');
  const [values, setValues] = useState(() => (data.itemValues.length ? data.itemValues
    : [{ name: 'value', hidden: true, text: '', binary: false }]).map((value, key) => ({ ...value, key })));
  const matchingApps = data.apps.filter(
    (item) => item.kind === 'app' && item.data.methodId === methodId && item.permissions.includes('reveal'),
  );
  const existingConnections = data.connections.filter(
    (item) => item.kind === 'connection' && item.data.methodId === methodId,
  );
  const methodUnavailable =
    data.kind === 'connection' &&
    (!method ||
      method.availability === 'unavailable');
  // Client credentials are entered with the connection itself, so only an application approved in a browser can be missing.
  const appMissing = data.kind === 'connection' && !!method && connectionMethod(method).requiresApp &&
    connectionMethod(method).browserAuthorization && matchingApps.length === 0;
  const unavailable = data.kind === 'object' && !sessionData.features.storage;
  const nameField = (
    <InputField
      name="name"
      label={t('name')}
      defaultValue={existing?.name ?? ''}
      required={!['connection', 'object'].includes(data.kind) || data.kind === 'connection' && !service}
      hint={data.kind === 'object' && fileName ? fileName : undefined}
      maxLength={200}
    />
  );
  const keyLabel = existing?.kind === 'connection' && method?.kind === 'token' && method.id === existing.data.methodId
    ? connectionKeyLabel(existing.data.methodName) : undefined;
  const keyTitle = keyLabel ? t('changeConnectionKey', { keyName: t(keyLabel) }) : undefined;
  if (keyTitle && existing && method?.kind === 'token' && !methodUnavailable && service && methods.length === 1 && targets.length <= 1 &&
      method.config.fields.length === 1 && method.config.fields[0]?.secret) return (
    <Page title={keyTitle} narrow back={{ to: back, label: existing.name }}>
      <ErrorNotice error={result && 'error' in result ? result.error : null} />
      {data.replaced && <Notice tone="warning">{t('errors.not_sealed_for_key')}</Notice>}
      <Form method="post" className="grid gap-4">
        <input type="hidden" name="connectionId" value={existing.id} />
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
      {unavailable && <Notice tone={'info'}>{t('featureUnavailable')}</Notice>}
      <Form method="post" encType="multipart/form-data">
        <div className="flex min-w-0 flex-col gap-6">
          <input type="hidden" name="version" value={existing?.version ?? ''} />
          {existing?.kind === 'connection' && (
            <input type="hidden" name="connectionId" value={existing.id} />
          )}
            <>
              {nameField}
              {data.kind === 'item' && (
                <Panel title={t('values')}>
                  <input type="hidden" name="valueCount" value={values.length} />
                  <p className="text-sm leading-relaxed text-muted-foreground">{t('valueHiddenHelp')}</p>
                  {values.map((value, index) => (
                    <fieldset key={value.key} className="grid min-w-0 gap-4 border-t pt-4">
                      <InputField name={'valueName:' + index} label={t('valueName')} defaultValue={value.name}
                        readOnly={value.binary} required maxLength={100} autoComplete="off" />
                      {value.binary
                        ? <p className="text-sm leading-relaxed text-muted-foreground">{t('valueNotText')}</p>
                        : <TextareaField name={'valueText:' + index} label={t('value')} defaultValue={value.text}
                            autoComplete="off" rows={3} spellCheck={false} />}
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
                      onClick={() => setValues([...values, { name: '', hidden: true, text: '', binary: false,
                        key: Math.max(...values.map(entry => entry.key)) + 1 }])}>
                      {t('addValue')}
                    </Button>
                  </div>
                </Panel>
              )}
              {data.kind === 'object' && (
                <InputField
                  type="file"
                  required
                  name="file"
                  label={t('file')}
                  onChange={(event) =>
                    setFileName((event.target as HTMLInputElement).files?.[0]?.name ?? '')
                  }
                />
              )}
              {['connection', 'app'].includes(data.kind) && (
                <Panel>
                  <SelectField
                    label={t('service')}
                    value={serviceId || 'none'}
                    disabled={!!existing && !(existing.kind === 'connection' && !existing.data.services.length)}
                    onValueChange={(value) => {
                      const selectedId = value === 'none' ? '' : value;
                      setServiceId(selectedId);
                      const next = data.catalog.find((item) => item.id === selectedId);
                      const nextTarget = next?.targets?.find(target => target.methods.some(key =>
                        eligibleMethods.some(method => method.id === next.methods[key]?.id)));
                      setTargetId(nextTarget?.id ?? '');
                      setMethodId(preferred(offered(next, nextTarget?.id))?.id ?? '');
                    }}
                  >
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
                    appSetupUrl={method ? `/p/${principal.id}/apps/new?method=${encodeURIComponent(method.id)}&service=${encodeURIComponent(serviceId)}` : undefined} />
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
          {!unavailable && !methodUnavailable && !appMissing && (
            <SaveBar
              back={back}
              label={
                data.kind === 'connection'
                  ? keyTitle ? 'save' : 'connect'
                  : existing
                    ? 'save'
                    : data.kind === 'object'
                      ? 'upload'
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
