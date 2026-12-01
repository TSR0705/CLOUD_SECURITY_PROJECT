import Link from 'next/link';
import { ShieldCheck, ScanSearch, Lock, FileCheck2, History, Cloud } from 'lucide-react';

export const metadata = {
  title: 'Secure Upload Gateway — scan every upload before it reaches your storage',
  description:
    'A developer gateway that quarantines, scans and approves each uploaded file before your application trusts it.',
};

const STEPS = [
  {
    icon: Lock,
    title: 'Quarantine first',
    text: 'Your server asks SUG for an upload session. Bytes stream into a separate quarantine bucket, never into trusted storage.',
  },
  {
    icon: ScanSearch,
    title: 'Scan the exact bytes',
    text: 'File-type and structure checks, archive limits, ClamAV and YARA-X rules run on the exact stored version.',
  },
  {
    icon: FileCheck2,
    title: 'Deterministic decision',
    text: 'Rules decide ALLOW, BLOCK or REVIEW. Errors, timeouts and unknown types never become ALLOW.',
  },
  {
    icon: ShieldCheck,
    title: 'Verified promotion',
    text: 'Before promotion SUG re-reads the same version and re-checks SHA-256 and size, then encrypts it with AES-256-GCM.',
  },
  {
    icon: History,
    title: 'Tamper-evident audit',
    text: 'Every step is written to a hash-chained audit log with signed checkpoints.',
  },
  {
    icon: Cloud,
    title: 'Cloud storage',
    text: 'AWS S3 is the primary store. A Google Cloud replica is built but only emulator-tested so far.',
  },
];

export default function WelcomePage() {
  return (
    <main className="min-h-screen bg-[var(--color-bg)] text-[var(--color-text-primary)]">
      <header className="mx-auto flex max-w-6xl items-center justify-between gap-3 px-4 py-5">
        <span className="flex min-w-0 items-center gap-2 font-semibold">
          <ShieldCheck className="h-5 w-5 shrink-0 text-[var(--color-accent)]" aria-hidden="true" />
          <span className="sm:hidden">SUG</span>
          <span className="hidden sm:inline">Secure Upload Gateway</span>
        </span>
        <nav
          aria-label="Site"
          className="flex items-center gap-3 whitespace-nowrap text-sm sm:gap-4"
        >
          <a
            href="#how"
            className="hidden text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)] sm:inline"
          >
            How it works
          </a>
          <a
            href="#beta"
            className="hidden text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)] sm:inline"
          >
            Developer beta
          </a>
          <Link
            href="/console/login"
            className="py-2 text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]"
          >
            Sign in
          </Link>
          <Link
            href="/console/signup"
            className="rounded-sm bg-[var(--color-accent)] px-4 py-2 font-semibold text-[#101110]"
          >
            Start free
          </Link>
        </nav>
      </header>

      <section className="mx-auto max-w-4xl px-4 py-16 text-center">
        <h1 className="text-4xl font-semibold leading-tight sm:text-5xl">
          Don&apos;t trust an upload until it has been checked.
        </h1>
        <p className="mx-auto mt-5 max-w-2xl text-lg text-[var(--color-text-secondary)]">
          SUG sits between your users and your storage. Every file lands in quarantine and is
          scanned. A decision is tied to the exact bytes, and only approved files are encrypted into
          trusted storage.
        </p>
        <div className="mt-8 flex justify-center gap-3">
          <Link
            href="/console/signup"
            className="rounded-sm bg-[var(--color-accent)] px-5 py-3 font-semibold text-[#101110]"
          >
            Create a free developer account
          </Link>
          <a href="#how" className="rounded-sm border border-[var(--color-border)] px-5 py-3">
            See how it works
          </a>
        </div>
      </section>

      <section id="how" className="mx-auto max-w-6xl px-4 py-12">
        <h2 className="mb-6 text-2xl font-semibold">How it protects uploads</h2>
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {STEPS.map((s) => (
            <div
              key={s.title}
              className="rounded-md border border-[var(--color-border)] bg-[var(--color-surface)] p-5"
            >
              <s.icon className="h-5 w-5 text-[var(--color-accent)]" />
              <h2 className="mt-3 font-semibold">{s.title}</h2>
              <p className="mt-2 text-sm text-[var(--color-text-secondary)]">{s.text}</p>
            </div>
          ))}
        </div>
      </section>

      <section className="mx-auto max-w-6xl px-4 py-12">
        <h2 className="mb-4 text-2xl font-semibold">Integrate in three calls</h2>
        <ol className="list-decimal space-y-2 pl-6 text-[var(--color-text-secondary)]">
          <li>
            Your server creates an upload session with its SUG API key (
            <code>POST /api/v1/upload/session</code>).
          </li>
          <li>
            The bytes are sent with the short-lived upload token (
            <code>PUT /api/v1/upload/:sessionId</code>).
          </li>
          <li>
            Your server polls the status and downloads approved files (
            <code>GET /api/v1/files/:id</code>).
          </li>
        </ol>
        <p className="mt-4 text-sm text-[var(--color-text-secondary)]">
          You need a server that can keep an API key secret. SUG stores the files, so you don&apos;t
          connect your own cloud account during the beta.
        </p>
      </section>

      <section id="beta" className="mx-auto max-w-6xl px-4 py-12">
        <div className="rounded-md border border-[var(--color-border)] bg-[var(--color-surface)] p-6">
          <h2 className="text-2xl font-semibold">Developer beta — free, with limits</h2>
          <ul className="mt-4 grid gap-2 text-sm sm:grid-cols-2">
            <li>Up to 3 projects per organization</li>
            <li>Up to 10 active API keys</li>
            <li>1,000 uploads per month</li>
            <li>25 MB maximum file size</li>
          </ul>
          <p className="mt-4 text-sm text-[var(--color-text-secondary)]">
            There are no paid plans and no billing yet. When you reach the monthly limit, new
            uploads are refused until the next month, and files already stored are kept. This is a
            beta built as a student project. It has no service-level agreement and no security
            certification, so don&apos;t use it for regulated or production data.
          </p>
        </div>
      </section>

      <footer className="mx-auto max-w-6xl px-4 py-10 text-sm text-[var(--color-text-tertiary)]">
        <span>Secure Upload Gateway · SRM 21CSE736P project</span>
        <span className="float-right">
          <Link href="/login">Operator sign-in</Link>
        </span>
      </footer>
    </main>
  );
}
