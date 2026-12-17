import { Link, useLoaderData, useSearchParams } from 'react-router';
import { useTranslation } from 'react-i18next';
import type { Route } from './+types/requests';
import { TransferView, listOf } from '../../../shared/contracts';
import { RequestView } from '../../../shared/operations';
import { api, signedIn } from '../api';
import { DateText, Empty, Page, Paging, Panel, State, usePolling } from '../components';
export async function clientLoader({ request }: Route.ClientLoaderArgs) {
  await signedIn(request);
  const [requests, transfers] = await Promise.all([
    api(
      '/requests?' + new URL(request.url).searchParams,
      { signal: request.signal },
      listOf(RequestView),
    ),
    api('/transfers', { signal: request.signal }, listOf(TransferView)),
  ]);
  return { requests, transfers };
}
export default function Requests() {
  const { t } = useTranslation();
  const { requests: data, transfers } = useLoaderData<typeof clientLoader>();
  const [search] = useSearchParams();
  usePolling(
    data.items.some((item) => item.state === 'pending') ||
      transfers.items.some((item) => item.state === 'pending' || item.state === 'accepted'),
    15000,
  );
  return (
    <Page title={t('requests')}>
      {transfers.items.length > 0 && (
        <Panel title={t('transfers')}>
          <ul className="divide-y divide-border">
            {transfers.items.map((item) => (
              <li key={item.id}>
                <Link
                  to={'/transfers/' + item.id}
                  className="flex items-center gap-4 py-3 first:pt-0 last:pb-0 transition-colors hover:bg-accent/50 focus-visible:outline-2 focus-visible:outline-ring"
                >
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="font-medium wrap-anywhere">{item.target.name}</div>
                    <div className="text-xs leading-relaxed text-muted-foreground wrap-anywhere">
                      {item.fromOwner.name} → {item.to.name} · <DateText value={item.createdAt} />
                    </div>
                  </div>
                  <State value={item.state} />
                </Link>
              </li>
            ))}
          </ul>
        </Panel>
      )}
      {data.items.length ? (
        <div className="overflow-hidden rounded-xl border bg-card">
          <ul className="divide-y divide-border">
            {data.items.map((item) => (
              <li key={item.id}>
                <Link
                  to={'/requests/' + item.id}
                  className="flex items-center gap-4 p-4 transition-colors hover:bg-accent/50 focus-visible:outline-2 focus-visible:outline-ring"
                >
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="font-medium wrap-anywhere">
                      {item.message || item.from.name}
                    </div>
                    <div className="text-xs leading-relaxed text-muted-foreground wrap-anywhere">
                      {
                        <>
                          {item.from.name} → {item.to?.name ?? '—'} · <DateText value={item.createdAt} />
                        </>
                      }
                    </div>
                  </div>
                  <State value={item.state} />
                </Link>
              </li>
            ))}
          </ul>
        </div>
      ) : (
        !transfers.items.length && <Empty />
      )}
      <Paging next={data.next} search={search} />
    </Page>
  );
}
