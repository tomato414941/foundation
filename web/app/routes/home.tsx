import { Button } from '../components/ui/button';
import { useLoaderData, Link } from 'react-router';
import { useTranslation } from 'react-i18next';
import type { Route } from './+types/home';
import { Resource, listOf } from '../../../shared/contracts';
import { api } from '../api';
import { Page } from '../components';
import { ResourceTable } from '../resource-table';
import { useWorkspace } from './workspace';
export async function clientLoader({ params, request }: Route.ClientLoaderArgs) {
  return api(
    `/principals/${params.owner}/resources?limit=20`,
    { signal: request.signal },
    listOf(Resource),
  );
}
export default function Home() {
  const { t } = useTranslation();
  const { principal } = useWorkspace();
  const data = useLoaderData<typeof clientLoader>();
  const prefix = '/p/' + principal.id;
  return (
    <Page
      title={principal.name}
      actions={
        principal.createKinds.includes('item') ? (
          <Button variant="default" asChild>
            <Link to={prefix + '/items/new?as=connection'}>{t('connect')}</Link>
          </Button>
        ) : null
      }
    >
      <ResourceTable items={data.items} kinds />
      <div className="flex min-w-0 flex-wrap items-center gap-4">
        <Button variant="ghost" asChild>
          <Link to={prefix + '/definitions'}>{t('definitions')}</Link>
        </Button>
        <Button variant="ghost" asChild>
          <Link to={prefix + '/methods'}>{t('methods')}</Link>
        </Button>
      </div>
    </Page>
  );
}
