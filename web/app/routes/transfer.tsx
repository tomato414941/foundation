import { Form, Link, redirect, useActionData, useLoaderData, useNavigation } from 'react-router';
import { useTranslation } from 'react-i18next';
import type { Route } from './+types/transfer';
import { TransferView } from '../../../shared/contracts';
import { actionResult, api, formText, session } from '../api';
import { custodyClient } from '../custody';
import { requireKeys } from '../keys';
import { Button } from '../components/ui/button';
import { Copy, DateText, Detail, ErrorNotice, Notice, Page, Panel, State, usePolling } from '../components';

export async function clientLoader({ params, request }: Route.ClientLoaderArgs) {
  const account = await session(request);
  if (!account.principal)
    throw redirect('/signin?returnTo=' + encodeURIComponent('/transfers/' + params.id));
  const transfer = await api('/transfers/' + params.id, { signal: request.signal }, TransferView);
  return { transfer, account };
}

export async function clientAction({ params, request }: Route.ClientActionArgs) {
  return actionResult(async () => {
    const form = await request.formData();
    const intent = formText(form, 'intent');
    const path = '/transfers/' + params.id;
    if (intent === 'accept' || intent === 'decline' || intent === 'cancel') {
      await api(path + '/' + intent, { method: 'POST', body: {} }, TransferView);
      return { ok: true };
    }
    if (intent === 'complete') {
      const transfer = await api(path, {}, TransferView);
      await requireKeys();
      await (await custodyClient()).completeTransfer(transfer);
      return { ok: true };
    }
    return { ok: true };
  });
}

export default function TransferPage() {
  const { transfer, account } = useLoaderData<typeof clientLoader>();
  const result = useActionData<typeof clientAction>();
  const navigation = useNavigation();
  const { t } = useTranslation();
  const active = transfer.state === 'pending' || transfer.state === 'accepted';
  usePolling(active, 5000);
  const busy = navigation.state !== 'idle';
  const submitting = (intent: string) => busy && navigation.formData?.get('intent') === intent;
  const sender = transfer.from.id === account.principal?.id;
  const sharePath = new URL(transfer.url).pathname;
  const hasActions = transfer.canAccept || transfer.canDecline || transfer.canComplete || transfer.canCancel;

  return (
    <Page title={t('transferTitle')} narrow>
      <ErrorNotice error={result && 'error' in result ? result.error : null} />
      <Panel>
        <Detail label={t('status')}><State value={transfer.state} /></Detail>
        <p className="font-medium leading-relaxed wrap-anywhere">
          {t('transferLine', { item: transfer.target.name, to: transfer.to.name })}
        </p>
        <Detail label={t('transferFrom')}>{transfer.fromOwner.name}</Detail>
        <Detail label={t('transferRecipient')}>{transfer.to.name}</Detail>
        {active && <Detail label={t('expires')}><DateText value={transfer.expiresAt} /></Detail>}

        {transfer.state === 'pending' && sender && (
          <>
            <p role="status" className="text-sm text-muted-foreground">
              {t('transferAwaitingRecipient', { name: transfer.to.name })}
            </p>
            <div className="flex min-w-0 flex-col gap-2">
              <p className="text-sm text-muted-foreground">{t('transferShareLink', { name: transfer.to.name })}</p>
              <div className="flex min-w-0 items-start gap-2">
                <Link className="min-w-0 break-all text-sm underline underline-offset-4" to={sharePath}>
                  {transfer.url}
                </Link>
                <Copy value={transfer.url} />
              </div>
            </div>
          </>
        )}

        {transfer.state === 'pending' && transfer.canAccept && (
          <p className="text-sm text-muted-foreground">{t('transferRecipientHelp')}</p>
        )}

        {transfer.state === 'accepted' && transfer.canComplete && (
          <Notice tone="info">{t('transferReadyToComplete', { name: transfer.to.name })}</Notice>
        )}

        {transfer.state === 'accepted' && !transfer.canComplete && (
          <p role="status" className="text-sm text-muted-foreground">
            {t('transferAwaitingSender', { name: transfer.from.name })}
          </p>
        )}

        {transfer.state === 'completed' && (
          <Notice tone="success">
            {t('transferCompleted', { item: transfer.target.name, to: transfer.to.name })}
          </Notice>
        )}

        {transfer.state === 'declined' && (
          <p role="status" className="text-sm text-muted-foreground">{t('transferDeclined')}</p>
        )}

        {transfer.state === 'cancelled' && (
          <p role="status" className="text-sm text-muted-foreground">{t('transferCancelled')}</p>
        )}

        {transfer.state === 'expired' && (
          <p role="status" className="text-sm text-muted-foreground">{t('transferExpired')}</p>
        )}

        {hasActions && (
          <Form method="post" className="flex flex-wrap items-center gap-3">
            {transfer.canAccept && (
              <Button type="submit" name="intent" value="accept" loading={submitting('accept')} disabled={busy}>
                {t('accept')}
              </Button>
            )}
            {transfer.canComplete && (
              <Button type="submit" name="intent" value="complete" loading={submitting('complete')} disabled={busy}>
                {t('completeTransfer')}
              </Button>
            )}
            {transfer.canDecline && (
              <Button type="submit" name="intent" value="decline" variant="ghost" disabled={busy}>
                {t('decline')}
              </Button>
            )}
            {transfer.canCancel && (
              <Button type="submit" name="intent" value="cancel" variant="ghost" disabled={busy}>
                {t('cancelTransfer')}
              </Button>
            )}
          </Form>
        )}
      </Panel>
    </Page>
  );
}
