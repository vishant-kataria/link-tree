import Link from 'next/link';
import { ArrowLeft, ArrowUpRight } from 'lucide-react';
import { basePath } from '@/lib/site-path';
import './paper.css';
import './studio.css';

export default function HubAdminEntry({
  hubLoginUrl,
  displayName = 'Vishant',
}: {
  hubLoginUrl: string;
  displayName?: string;
}) {
  return (
    <main className="world studio">
      <div
        className="studio-scene"
        aria-hidden="true"
        style={{ backgroundImage: `url(${basePath}/scenes/spring.webp)` }}
      />
      <header className="topbar">
        <Link className="wordmark" href="/">
          {displayName}
        </Link>
      </header>
      <section className="login-panel" aria-label="Vishant Admin Hub Entry">
        <div className="envelope" aria-hidden="true" />
        <h1>Welcome back.</h1>
        <p>Sign in to tend to your little corner.</p>
        <a className="primary-action" href={hubLoginUrl} rel="noopener noreferrer">
          Sign in with Vishant Admin <ArrowUpRight size={16} />
        </a>
        <p className="helper">
          Central credentials and MFA are verified exclusively at Vishant Admin Hub. No password is collected here.
        </p>
        <Link className="back-link" href="/admin?native=1">
          Emergency native sign-in
        </Link>
        <Link className="back-link" href="/">
          <ArrowLeft size={14} /> Back to links
        </Link>
      </section>
    </main>
  );
}
