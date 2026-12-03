import { Fragment } from 'react';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import type { Route } from './+types/privacy';
import { Page } from '../components';

export const meta: Route.MetaFunction = () => [{ title: 'Privacy Policy · Foundation' }];

// A paragraph, or a list of short points.
type Block = string | string[];
interface Policy { title: string; updated: string; intro: string; sections: Array<{ heading: string; blocks: Block[] }> }

const policies: Record<'ja' | 'en', Policy> = {
  ja: {
    title: 'プライバシーポリシー',
    updated: '最終更新日: 2026年12月3日',
    intro: 'Foundation は、あなたの機械や AI が、あなたの代わりにほかのサービスを使えるようにするサービスです。このページでは、Foundation が受け取る情報と、その扱いを説明します。',
    sections: [
      { heading: 'アカウントの情報', blocks: [
        'Foundation は、アカウントのために次の情報を保存します。',
        ['あなたが付けた名前', 'サインインの手段（メールアドレス、パスキー、機械の鍵）', 'アカウントで行った操作の記録'],
        'サインイン用のメールは、メール送信サービスの Resend を通して送ります。',
      ] },
      { heading: '預けた値', blocks: [
        '隠す値（API キーやトークンなど）は、あなたの端末の上で、開いてよい人と機械の鍵で暗号化してから Foundation に送ります。Foundation のサーバーは暗号化されたものだけを保存し、中身を読めません。',
      ] },
      { heading: 'Google から受け取る情報', blocks: [
        'Foundation で Google アカウントをつなぐと、Foundation は Google から次の情報を受け取ります。',
        ['アクセストークン、リフレッシュトークンと、その有効期限', 'あなたが許可した権限の一覧'],
        'ID トークンを受け取ったときは、保存せずに捨てます。Foundation は、Google アカウントのメールアドレスやプロフィールを取りにいきません。',
        '求める権限は、つなぐときにあなたが次の中から選びます。',
        ['Gmail のメールと設定を読む（gmail.readonly）', 'Gmail でメールを送る（gmail.send）',
          'Google Cloud のリソースを見る、変える、消す（cloud-platform）', 'メールアドレスを見る（userinfo.email）',
          'Google アカウントと結びつける（openid）'],
      ] },
      { heading: 'Google から受け取った情報の使い方', blocks: [
        'トークンは、あなたが動かすコマンドや AI エージェントに Google の API を使わせるためだけに使います。トークンの受け取りと更新は、あなたの端末（ブラウザか Foundation のコマンド）が Google と直接行います。',
        'つなぐとき、Google はあなたのブラウザを Foundation のサーバーに戻します。サーバーはそのとき受け取る認可コードを、つなぎ始めた端末の鍵ですぐに暗号化し、暗号化したものだけを残します。その端末がそれを開いて、トークンを受け取ります。',
        'Foundation のサーバーは Google の API を呼びません。Gmail のメールなど、Google の API から読むデータは、コマンドを動かしたあなたの機械に届き、Foundation のサーバーには届きません。',
      ] },
      { heading: '保存のしかた', blocks: [
        'トークンは、あなたの端末の上で、そのつながりを開いてよい人と機械の鍵で暗号化してから Foundation に送ります。Foundation のサーバーは、暗号化されたものだけを AWS の東京リージョンにあるデータベースに保存します。サーバーはトークンを読めず、Foundation の運営者も読めません。',
      ] },
      { heading: '共有しないこと', blocks: [
        'Foundation は、Google から受け取った情報を売りません。広告に使わず、ほかの人や会社に渡さず、AI モデルの学習にも使いません。',
        'Foundation による Google API から受け取った情報の使用と、ほかのアプリへの転送は、Limited Use の要件を含む Google API Services User Data Policy に従います。',
      ] },
      { heading: '消し方', blocks: [
        'つながりは、Foundation の画面かコマンドでいつでも消せます。消すと、保存していた暗号化済みのトークンも消えます。設定の画面からアカウントを削除すると、アカウントが持つデータもすべて消えます。',
        '暗号化されたままの写しは、操作の記録とデータベースのバックアップにしばらく残ります。操作の記録はアカウントを削除すると消え、バックアップは新しいものと入れ替わると消えます。',
        'Foundation でつながりを消しても、Google 側の許可は残ります。Google 側の許可は、Google アカウントの、つないだアプリを管理するページ（https://myaccount.google.com/connections）で取り消せます。',
      ] },
      { heading: '問い合わせ先', blocks: [
        'このポリシーと、Foundation が扱う情報についての問い合わせは、support@foundationsystems.app に送ってください。',
      ] },
      { heading: 'このポリシーの変更', blocks: [
        'このポリシーを変えるときは、このページを書き換え、最終更新日を改めます。',
      ] },
    ],
  },
  en: {
    title: 'Privacy Policy',
    updated: 'Last updated: December 3, 2026',
    intro: 'Foundation is a service that lets your machines and AI use other services on your behalf. This page explains what information Foundation receives and how it handles it.',
    sections: [
      { heading: 'Account information', blocks: [
        'Foundation keeps the following information for your account:',
        ['The name you give it', 'How you sign in (email addresses, passkeys and machine keys)', 'A record of the operations made in your account'],
        'Sign-in emails are sent through Resend, an email delivery service.',
      ] },
      { heading: 'Values you keep', blocks: [
        'Hidden values, such as API keys and tokens, are encrypted on your device for the keys of the people and machines that may open them before they are sent to Foundation. Foundation’s server stores only the encrypted form and cannot read what is inside.',
      ] },
      { heading: 'Information received from Google', blocks: [
        'When you connect a Google account in Foundation, Foundation receives the following from Google:',
        ['Access and refresh tokens, and when they expire', 'The list of permissions you granted'],
        'If Google returns an ID token, Foundation discards it without storing it. Foundation does not request the email address or profile of your Google account.',
        'You choose which permissions to ask for when you connect, from these:',
        ['Read Gmail messages and settings (gmail.readonly)', 'Send Gmail messages (gmail.send)',
          'View, modify and delete Google Cloud resources (cloud-platform)', 'View your email address (userinfo.email)',
          'Associate you with your Google account (openid)'],
      ] },
      { heading: 'How information from Google is used', blocks: [
        'Tokens are used only to let the commands and AI agents you run use Google APIs. Your device (a browser or the Foundation command) receives and renews the tokens directly from Google.',
        'When you connect, Google sends your browser back to Foundation’s server. The server at once encrypts the authorization code it receives for the key of the device that started the connection, and keeps only the encrypted form. That device opens it and receives the tokens.',
        'Foundation’s server does not call Google APIs. Data read through Google APIs, such as Gmail messages, reaches the machine that ran the command, not Foundation’s server.',
      ] },
      { heading: 'How it is stored', blocks: [
        'Tokens are encrypted on your device for the keys of the people and machines that may open the connection before they are sent to Foundation. Foundation’s server stores only the encrypted form, in a database in the AWS Tokyo region. The server cannot read the tokens, and neither can the people who run Foundation.',
      ] },
      { heading: 'What is not shared', blocks: [
        'Foundation does not sell information received from Google. It does not use it for advertising, give it to other people or companies, or use it to train AI models.',
        'Foundation’s use and transfer to any other app of information received from Google APIs will adhere to the Google API Services User Data Policy, including the Limited Use requirements.',
      ] },
      { heading: 'How to delete it', blocks: [
        'You can delete a connection at any time in Foundation’s pages or with its command. Deleting it deletes the encrypted tokens that were stored. Deleting your account in its settings deletes everything the account holds.',
        'Encrypted copies remain for a while in the record of operations and in database backups. The record of operations is deleted with your account, and backups are deleted as newer ones replace them.',
        'Deleting a connection in Foundation does not remove the permission you gave at Google. You can remove it on the page of your Google Account that manages connected apps (https://myaccount.google.com/connections).',
      ] },
      { heading: 'Contact', blocks: [
        'Send questions about this policy and the information Foundation handles to support@foundationsystems.app.',
      ] },
      { heading: 'Changes to this policy', blocks: [
        'When this policy changes, this page is updated along with its last updated date.',
      ] },
    ],
  },
};

const policyLinks = {
  'https://myaccount.google.com/connections': 'https://myaccount.google.com/connections',
  'support@foundationsystems.app': 'mailto:support@foundationsystems.app',
  'Google API Services User Data Policy': 'https://developers.google.com/terms/api-services-user-data-policy',
} as const;
const linkPattern = new RegExp('(' + Object.keys(policyLinks).map(text => text.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')).join('|') + ')');
function linked(text: string): ReactNode {
  return text.split(linkPattern).map((part, index) => {
    const href = Object.hasOwn(policyLinks, part) ? policyLinks[part as keyof typeof policyLinks] : null;
    if (!href) return <Fragment key={index}>{part}</Fragment>;
    return <a key={index} href={href} className="underline underline-offset-4 hover:text-foreground"
      {...(href.startsWith('https:') ? { target: '_blank', rel: 'noopener noreferrer' } : {})}>{part}</a>;
  });
}

export default function Privacy() {
  const { i18n } = useTranslation();
  const policy = policies[i18n.language === 'en' ? 'en' : 'ja'];
  return (
    <div className="py-8 sm:py-12">
      <Page title={policy.title} narrow>
        <div className="flex flex-col gap-8 leading-relaxed text-muted-foreground">
          <div className="flex flex-col gap-3">
            <p className="text-sm">{policy.updated}</p>
            <p>{policy.intro}</p>
          </div>
          {policy.sections.map(section => (
            <section key={section.heading} className="flex flex-col gap-3">
              <h2 className="text-lg font-semibold text-foreground">{section.heading}</h2>
              {section.blocks.map((block, index) => typeof block === 'string'
                ? <p key={index}>{linked(block)}</p>
                : <ul key={index} className="list-disc space-y-1 pl-6">{block.map(point => <li key={point}>{point}</li>)}</ul>)}
            </section>
          ))}
        </div>
      </Page>
    </div>
  );
}
