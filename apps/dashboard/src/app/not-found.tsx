import Link from 'next/link';
import { FileQuestion } from 'lucide-react';
import { SugSymbol } from '../components/brand/sug-symbol';

export default function NotFound() {
  return (
    <main
      id="main-content"
      className="flex min-h-dvh w-full flex-col items-center justify-center gap-6 bg-[#0b0c0b] bg-dotted-grid p-4 text-neutral-100"
    >
      <Link
        href="/welcome"
        className="flex min-h-10 items-center gap-3 rounded-lg px-2 text-base font-semibold tracking-tight text-white"
      >
        <SugSymbol size={32} />
        Secure Upload Gateway
      </Link>
      <div className="w-full max-w-md rounded-2xl border border-[#242724] bg-[#141614] p-6 text-center shadow-2xl">
        <div className="mx-auto mb-3 flex h-10 w-10 items-center justify-center rounded-full border border-[#242724] bg-[#1c1f1c] text-neutral-400">
          <FileQuestion className="h-5 w-5" aria-hidden="true" />
        </div>
        <h1 className="text-lg font-semibold text-white">Page not found</h1>
        <p className="mt-1 text-sm text-neutral-400">
          The page you asked for does not exist or has moved.
        </p>
        <div className="mt-5 flex flex-col gap-2 sm:flex-row">
          <Link
            href="/console"
            className="flex min-h-10 flex-1 items-center justify-center rounded-xl bg-[#d2f84b] px-4 text-sm font-bold text-black hover:bg-[#e2fa6c]"
          >
            Developer console
          </Link>
          <Link
            href="/overview"
            className="flex min-h-10 flex-1 items-center justify-center rounded-xl border border-[#242724] bg-[#191b19] px-4 text-sm font-medium text-neutral-200 hover:bg-[#1c1f1c]"
          >
            Operator dashboard
          </Link>
        </div>
      </div>
    </main>
  );
}
