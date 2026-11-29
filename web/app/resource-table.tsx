import { Link } from 'react-router';
import { File, KeyRound, Link2, Plug } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { applicationOf, connectionOf } from '../../shared/contracts';
import type { ResourceView } from '../../shared/contracts';
import { Bytes, DateText, Empty, State } from './components';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from './components/ui/table';
import { hasSection, resourcePath, sectionFor } from './navigation';
import { connectionMethodName } from './connection-method-labels';

export function ResourceTable({
  items: listed,
  kinds = false,
  search = false,
  ownerId,
  ownerNames,
}: {
  items: ResourceView[];
  kinds?: boolean;
  search?: boolean;
  ownerId?: string;
  ownerNames?: Record<string, string>;
}) {
  const { t } = useTranslation();
  const items = listed.filter(item => hasSection(item.kind));
  if (!items.length) return <Empty search={search} />;
  return (
    <div className="overflow-hidden rounded-xl border bg-card">
      <Table>
        <TableHeader>
          <TableRow className="hover:bg-transparent">
            <TableHead className="px-5 text-xs font-normal text-muted-foreground">{t('name')}</TableHead>
            <TableHead className="hidden px-5 text-xs font-normal text-muted-foreground sm:table-cell">
              {t(kinds ? 'kind' : 'status')}
            </TableHead>
            <TableHead className="hidden px-5 text-xs font-normal text-muted-foreground lg:table-cell">
              {t('updated')}
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {items.map((item) => {
            const connection = connectionOf(item), application = applicationOf(item);
            const state = connection?.state ?? null;
            const stateBadge = state && <State value={state} />;
            // An item is as large as what its hidden values seal.
            const sealedSize = item.kind === 'item'
              ? item.data.values.reduce((total, value) => total + (value.hidden ? value.bytes : 0), 0) : null;
            const Icon =
              connection
                ? Link2
                : item.kind === 'item' && !application
                  ? KeyRound
                  : item.kind === 'object'
                    ? File
                    : Plug;
            return (
              <TableRow key={item.id}>
                <TableCell className="px-5 py-4">
                  <div className="flex min-w-0 items-center gap-3">
                    <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border bg-background/60 text-muted-foreground">
                      <Icon className="size-4" aria-hidden="true" />
                    </span>
                    <div className="min-w-0 space-y-1">
                      <Link
                        to={resourcePath(item)}
                        className="font-medium whitespace-normal underline-offset-4 hover:underline wrap-anywhere"
                      >
                        {item.name}
                      </Link>
                      {connection && (
                        <p className="text-xs whitespace-normal text-muted-foreground wrap-anywhere">
                          {connectionMethodName(connection.methodName, t)}
                        </p>
                      )}
                      {application && (
                        <p className="text-xs whitespace-normal text-muted-foreground wrap-anywhere">{t('app')}</p>
                      )}
                      {item.kind === 'item' && item.data.values.length > 1 && (
                        <p className="text-xs whitespace-normal text-muted-foreground wrap-anywhere">
                          {item.data.values.map(value => value.name).join(', ')}
                        </p>
                      )}
                      {ownerNames && item.ownerId !== ownerId && (
                        <p className="text-xs whitespace-normal text-muted-foreground wrap-anywhere">
                          {t('owner')}: {' '}
                          <Link to={`/p/${item.ownerId}/${sectionFor(item.kind)}`} className="underline-offset-4 hover:underline">
                            {ownerNames[item.ownerId] ?? item.ownerId}
                          </Link>
                        </p>
                      )}
                      <div className="flex gap-2 text-xs text-muted-foreground sm:hidden">
                        {stateBadge}
                        {item.kind === 'object' && <Bytes value={item.data.size} />}
                        {sealedSize !== null && <Bytes value={sealedSize} />}
                      </div>
                    </div>
                  </div>
                </TableCell>
                <TableCell className="hidden px-5 py-4 text-muted-foreground sm:table-cell">
                  {kinds ? (
                    t(item.kind === 'object' ? 'object' : sectionFor(item.kind))
                  ) : state ? (
                    stateBadge
                  ) : item.kind === 'object' ? (
                    <Bytes value={item.data.size} />
                  ) : sealedSize !== null ? (
                    <Bytes value={sealedSize} />
                  ) : (
                    '—'
                  )}
                </TableCell>
                <TableCell className="hidden px-5 py-4 text-xs text-muted-foreground lg:table-cell">
                  <DateText value={item.updatedAt} />
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </div>
  );
}
