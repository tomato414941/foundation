import { InputField, SelectField } from '../form-fields';
import { SelectItem } from '../components/ui/select';
import { PrincipalField } from '../principal-field';
import { Notice } from '../components';
import { Form, redirect, useLoaderData, useActionData } from 'react-router';
import { useTranslation } from 'react-i18next';
import type { Route } from './+types/resource-transfer';
import { Resource, connectionOf } from '../../../shared/contracts';
import { proposeTransfer } from '../../../shared/client';
import { actionResult, api, browserApi, formText, session } from '../api';
import { custodyClient } from '../custody';
import { requireKeys } from '../keys';
import { ErrorNotice, Page, SaveBar } from '../components';
import { resourcePath } from '../navigation';
import { useWorkspace } from './workspace';
export async function clientLoader({ params }: Route.ClientLoaderArgs) {
  return api('/resources/' + params.id, {}, Resource);
}
export async function clientAction({ params, request }: Route.ClientActionArgs) {
  return actionResult(async () => {
    const form = await request.formData();
    const to = formText(form, 'to');
    const [item, account] = await Promise.all([
      api('/resources/' + params.id, {}, Resource),
      session(),
    ]);
    const controlled = account.principals.some((p) => p.id === to && p.permissions.includes('create'));
    if (controlled) {
      await requireKeys();
      await (await custodyClient()).transferItemSameController(item, to);
      return redirect(`/p/${params.owner}/${params.section}`);
    }
    const transfer = await proposeTransfer(browserApi, { kind: 'item', targetId: item.id, to });
    return redirect('/transfers/' + transfer.id);
  });
}
export default function Transfer() {
  const item = useLoaderData<typeof clientLoader>();
  const result = useActionData<typeof clientAction>();
  const { t } = useTranslation();
  const { session } = useWorkspace();
  const conn = connectionOf(item);
  const controlled = session.principals.filter(
    (principal) => principal.id !== item.ownerId && principal.permissions.includes('create'),
  );
  if (conn?.kind === 'managed') {
    return (
      <Page title={t('transfer')} narrow back={{ to: resourcePath(item), label: item.name }}>
        <ErrorNotice error={result && 'error' in result ? result.error : null} />
        <Notice tone="info">{t('managedConnectionTransferHelp')}</Notice>
        {controlled.length ? (
          <Form method="post" className="grid gap-4">
            <SelectField name="to" label={t('transferRecipient')} defaultValue={controlled[0]!.id}>
              {controlled.map((principal) => (
                <SelectItem key={principal.id} value={principal.id}>
                  {principal.name}
                </SelectItem>
              ))}
            </SelectField>
            <SaveBar back={resourcePath(item)} label="transfer" />
          </Form>
        ) : (
          <p className="text-sm text-muted-foreground">{t('managedConnectionNoTarget')}</p>
        )}
      </Page>
    );
  }
  if (conn) {
    return (
      <Page title={t('transfer')} narrow back={{ to: resourcePath(item), label: item.name }}>
        <ErrorNotice error={result && 'error' in result ? result.error : null} />
        <Form method="post" className="grid gap-4">
          <PrincipalField
            name="to"
            label={t('transferRecipient')}
            idLabel={t('transferTo')}
            principals={controlled}
          />
          <p className="text-sm text-muted-foreground">{t('connectionTransferHelp')}</p>
          <SaveBar back={resourcePath(item)} label="transfer" />
        </Form>
      </Page>
    );
  }
  return (
    <Page title={t('transfer') + ' — ' + item.name} narrow>
      <ErrorNotice error={result && 'error' in result ? result.error : null} />
      <Notice tone={'info'}>{t('transferHelp')}</Notice>
      <Form method="post">
        <div className="flex min-w-0 flex-col gap-6">
          <InputField name="to" label={t('transferTo')} required />
          <SaveBar back={resourcePath(item)} label="transfer" />
        </div>
      </Form>
    </Page>
  );
}
