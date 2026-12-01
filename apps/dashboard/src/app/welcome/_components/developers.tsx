'use client';

import { useRef, useState } from 'react';
import { Check, Copy } from 'lucide-react';
import s from '../welcome.module.css';
import { CODE, DOCS } from './content';

type Lang = keyof typeof CODE;
const LANGS: { id: Lang; label: string }[] = [
  { id: 'curl', label: 'cURL' },
  { id: 'ts', label: 'TypeScript' },
];
const TOKEN_CLASS: Record<string, string | undefined> = {
  c: s.tokC,
  s: s.tokS,
  k: s.tokK,
  p: undefined,
};

export function Developers() {
  const [lang, setLang] = useState<Lang>('curl');
  const [copied, setCopied] = useState<'idle' | 'ok' | 'fail'>('idle');
  const tabs = useRef<(HTMLButtonElement | null)[]>([]);
  const text = CODE[lang].map((t) => t.v).join('');

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied('ok');
    } catch {
      setCopied('fail');
    }
    window.setTimeout(() => setCopied('idle'), 2000);
  };

  const onKey = (e: React.KeyboardEvent) => {
    if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
    e.preventDefault();
    const i = LANGS.findIndex((l) => l.id === lang);
    const next = (i + (e.key === 'ArrowRight' ? 1 : LANGS.length - 1)) % LANGS.length;
    setLang(LANGS[next]?.id ?? 'curl');
    tabs.current[next]?.focus();
  };

  return (
    <section id="developers" className={s.section} aria-labelledby="dev-title">
      <div className={s.container}>
        <div className={s.dev}>
          <div>
            <p className={s.eyebrow}>For developers</p>
            <h2 id="dev-title" className={s.h2} style={{ marginTop: 16 }}>
              Three calls between an upload and a trusted file.
            </h2>
            <ol className={s.devSteps} style={{ marginTop: 32 }}>
              <li>
                <div>
                  <b>Create a project and an API key</b>
                  <p>
                    Sign up in the developer console, pick a policy preset, create a key with upload
                    and read scopes.
                  </p>
                </div>
              </li>
              <li>
                <div>
                  <b>Open a session, stream the bytes</b>
                  <p>
                    The policy checks name, type and size first; the bytes go to quarantine with a
                    single-use token.
                  </p>
                </div>
              </li>
              <li>
                <div>
                  <b>Wait for a terminal status</b>
                  <p>
                    PROMOTED means stored encrypted. BLOCKED, IN_REVIEW and ERROR mean: do not use
                    the file.
                  </p>
                </div>
              </li>
              <li>
                <div>
                  <b>Download only promoted files</b>
                  <p>
                    Files are decrypted and verified before they are returned to your application.
                  </p>
                </div>
              </li>
            </ol>
            <div className={s.ctaRow} style={{ marginTop: 28 }}>
              <a
                href={DOCS.quickstart}
                className={`${s.btn} ${s.btnGhost}`}
                target="_blank"
                rel="noreferrer"
              >
                Quick start
              </a>
              <a
                href={DOCS.apiReference}
                className={`${s.btn} ${s.btnGhost}`}
                target="_blank"
                rel="noreferrer"
              >
                API reference
              </a>
            </div>
          </div>

          <div className={s.editor}>
            <div className={s.editorBar}>
              <div className={s.tabs} role="tablist" aria-label="Code language" onKeyDown={onKey}>
                {LANGS.map((l, i) => (
                  <button
                    key={l.id}
                    ref={(el) => {
                      tabs.current[i] = el;
                    }}
                    type="button"
                    role="tab"
                    id={`ctab-${l.id}`}
                    aria-selected={lang === l.id}
                    aria-controls="code-panel"
                    tabIndex={lang === l.id ? 0 : -1}
                    className={s.tab}
                    onClick={() => setLang(l.id)}
                  >
                    {l.label}
                  </button>
                ))}
              </div>
              <button type="button" className={s.iconBtn} onClick={copy} aria-label="Copy code">
                {copied === 'ok' ? <Check size={14} aria-hidden /> : <Copy size={14} aria-hidden />}
                <span style={{ fontSize: 12.5 }}>
                  {copied === 'ok' ? 'Copied' : copied === 'fail' ? 'Copy failed' : 'Copy'}
                </span>
              </button>
            </div>
            <pre id="code-panel" role="tabpanel" aria-labelledby={`ctab-${lang}`} tabIndex={0}>
              <code>
                {CODE[lang].map((t, i) => (
                  <span key={i} className={TOKEN_CLASS[t.t]}>
                    {t.v}
                  </span>
                ))}
              </code>
            </pre>
            <p className={s.note} style={{ padding: '0 20px 18px' }}>
              <code className={s.mono}>@sug/sdk</code> is a workspace package and is not published
              to npm yet. There are no webhooks: poll the status endpoint.
            </p>
          </div>
        </div>
      </div>
    </section>
  );
}
