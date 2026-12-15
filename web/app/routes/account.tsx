import { Button } from '../components/ui/button';
import { Link, useActionData, useLoaderData } from 'react-router';
import { useTranslation } from 'react-i18next';
import type { Route } from './+types/account';
import { Credential, Principal, listOf } from '../../../shared/contracts';
import { actionResult, api, formText, signedIn } from '../api';
import { Copy, Detail, ErrorNotice, Notice, Page, Panel } from '../components';
import { CredentialList } from '../credentials-panel';

export async function clientLoader({ request }: Route.ClientLoaderArgs) {
  const session = await signedIn(request);
  const id = session.principal!.id;
  const [principal, credentials] = await Promise.all([
    api('/principals/' + id, { signal: request.signal }, Principal),
    api('/principals/' + id + '/credentials', { signal: request.signal }, listOf(Credential)),
  ]);
  return { session, principal, credentials: credentials.items };
}
export async function clientAction({ request }: Route.ClientActionArgs) {
  return actionResult(async () => {
    const form = await request.formData();
    const id = (await signedIn(request)).principal!.id, intent = formText(form, 'intent');
    const credential = '/principals/' + id + '/credentials/' + formText(form, 'credentialId');
    if (intent === 'renameCredential') await api(credential, { method: 'PATCH', body: { name: formText(form, 'name') } });
    else if (intent === 'credential') await api(credential, { method: 'DELETE' });
    return { ok: true };
  });
}
export default function Account() {
  const { t } = useTranslation();
  const data = useLoaderData<typeof clientLoader>();
  const result = useActionData<typeof clientAction>();
  const { principal } = data;
  const adding = '/p/' + principal.id + '/settings/credentials/new?returnTo=/account&kind=';
  const signins = data.credentials.filter((item) => item.kind !== 'key');
  const keys = data.credentials.filter((item) => item.kind === 'key');
  return (
    <Page title={t('account')} narrow>
      <ErrorNotice error={result && 'error' in result ? result.error : null} />
      {result && 'ok' in result && <Notice tone="success">{t('saved')}</Notice>}
      <Panel title={t('general')}>
        <Detail label={t('name')}>{principal.name}</Detail>
        <Detail label={t('id')}>{principal.id}<Copy value={principal.id} /></Detail>
        <div><Button variant="outline" asChild><Link to={'/p/' + principal.id + '/settings/general'}>{t('accountSettings')}</Link></Button></div>
      </Panel>
      <Panel title={t('signinMethods')}>
        <CredentialList items={signins} currentId={data.session.credentialId}
          status={(item) => item.kind === 'passkey' ? t('passkey') + ' · ' + t(item.canOpen ? 'passkeyHolds' : 'passkeyLacks') : t(item.kind)} />
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" asChild><Link to={adding + 'passkey'}>{t('addPasskey')}</Link></Button>
          {data.session.features.email && <Button variant="outline" asChild><Link to={adding + 'email'}>{t('addEmail')}</Link></Button>}
        </div>
      </Panel>
      <Panel title={t('apiKeys')}>
        {keys.length ? <CredentialList items={keys} currentId={data.session.credentialId}
          status={(item) => t('apiKey') + ' · ' + t(item.canOpen ? 'apiKeyHolds' : 'apiKeyLacks')} />
          : <p className="leading-relaxed text-muted-foreground">{t('noApiKeys')}</p>}
        <div><Button variant="outline" asChild><Link to={adding + 'key'}>{t('issueKey')}</Link></Button></div>
      </Panel>
    </Page>
  );
}
