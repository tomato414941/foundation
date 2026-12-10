import { useState } from 'react';
import { applicationOf, connectionOf } from '../../shared/contracts';
import type { ReactNode } from 'react';
import { Link } from 'react-router';
import { Notice } from './components';
import { useTranslation } from 'react-i18next';
import { connectionMethod } from '../../shared/connection-methods';
import { InputField, SelectField } from './form-fields';
import { SelectItem } from './components/ui/select';
import { ServiceFields } from './connection-fields';
import type { ConnectionFieldsProps } from './connection-fields';

export function ApplicationConnectionFields({ purpose, compact = false, method, existing, appMaterial, apps, selectedAppId, clientId,
  preparedFields, fieldValues, onFieldsChange, appSetupUrl, identifierLabel = 'clientId', secretLabel = 'clientSecret',
  callback = false, secretRequired = false, secretVisible = true, children }: ConnectionFieldsProps & {
    identifierLabel?: string; secretLabel?: string; callback?: boolean; secretRequired?: boolean; children?: ReactNode;
    secretVisible?: boolean;
  }) {
  const { t } = useTranslation(), behavior = method ? connectionMethod(method) : undefined;
  const defaults = method?.kind === 'oauth' ? method.config.defaults : {};
  // An authorization code application is registered on its own beforehand, because many people sign in and approve
  // the same one. Client credentials, such as an OVHcloud service account, are themselves the credential: no one
  // approves them and each connection has its own. Registering them as a separate step would only add a step, so they
  // are entered with the connection, which registers them as its application.
  const direct = purpose === 'connection' && !!behavior?.requiresApp && !behavior.browserAuthorization;
  const held = connectionOf(existing);
  const [appId, setAppId] = useState(selectedAppId ?? (held?.kind === 'managed' ? held.appId ?? '' : apps[0]?.id ?? (direct ? 'new' : '')));
  const inline = direct && appId === 'new';
  const chooseApp = !compact || !selectedAppId && (apps.length > 1 || direct);
  const selected = apps.find(item => item.id === appId);
  const applicationFields = applicationOf(selected)?.fields ?? {};
  return <>
    {purpose === 'connection' && <>
      {behavior?.requiresApp && apps.length > 0 && (chooseApp ? <SelectField name="appId" label={t('app')} value={appId} onValueChange={value => {
        setAppId(value);
        const app = apps.find(item => item.id === value);
        const registered = applicationOf(app);
        if (registered) onFieldsChange?.(registered.fields);
      }} disabled={!!selectedAppId}>
        {apps.map(item => <SelectItem key={item.id} value={item.id}>{item.name}</SelectItem>)}
        {direct && <SelectItem value="new">{t('newApplication')}</SelectItem>}
      </SelectField> : <input type="hidden" name="appId" value={appId} />)}
      {behavior?.requiresApp && !apps.length && !direct && <Notice tone="info">
        <p>{t('appRequired')}</p>
        {appSetupUrl && <Link className="mt-2 inline-block underline underline-offset-4" to={appSetupUrl}>{t('prepareConnectionApp')}</Link>}
      </Notice>}
      {children}
    </>}
    {(purpose === 'app' || inline) && <>
      <InputField name="clientId" required label={t(identifierLabel)}
        defaultValue={clientId ?? applicationOf(existing)?.clientId ?? ''} readOnly={!!clientId} />
      {secretVisible && <InputField name="clientSecret" type="password" autoComplete="new-password" required={(inline || !existing) && secretRequired}
        label={t(secretLabel)} hint={existing ? t('unchangedSecret') : undefined} />}
      {callback && <InputField label={t('callbackUrl')}
        value={typeof window !== 'undefined' ? window.location.origin + '/oauth/callback' : ''} readOnly />}
      {method && <ServiceFields method={method} fields={behavior!.fields} defaults={defaults} existing={existing}
        appMaterial={appMaterial} preparedFields={preparedFields} fieldValues={fieldValues} onFieldsChange={onFieldsChange} />}
    </>}
    {purpose === 'connection' && !inline && method && <ServiceFields method={method}
      fields={behavior!.fields.filter(field => field.secret === false && field.visibility !== 'application')} defaults={defaults} existing={existing} appMaterial={null}
      preparedFields={{ ...applicationFields, ...preparedFields }} fieldValues={fieldValues} onFieldsChange={onFieldsChange} />}
    {purpose === 'connection' && !inline && behavior?.fields.filter(field => field.secret === false && field.visibility === 'application')
      .map(field => <input key={field.name} type="hidden" name={'field.' + field.name}
        value={preparedFields?.[field.name] ?? applicationFields[field.name] ?? ''} />)}
  </>;
}
