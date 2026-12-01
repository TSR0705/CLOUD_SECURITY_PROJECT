'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { Menu, X } from 'lucide-react';
import s from '../welcome.module.css';
import { NAV } from './content';
import { SugSymbol } from './symbol';

export function SiteNav() {
  const [open, setOpen] = useState(false);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    const mq = window.matchMedia('(min-width: 1024px)');
    const onWide = () => mq.matches && setOpen(false);
    window.addEventListener('keydown', onKey);
    mq.addEventListener('change', onWide);
    return () => {
      window.removeEventListener('keydown', onKey);
      mq.removeEventListener('change', onWide);
    };
  }, [open]);

  return (
    <div className={s.navWrap}>
      <nav className={s.nav} aria-label="Main">
        <a href="#top" className={s.brand} aria-label="Secure Upload Gateway, back to top">
          <SugSymbol />
          <span>Secure Upload Gateway</span>
        </a>
        <ul className={s.navLinks}>
          {NAV.map((n) => (
            <li key={n.href}>
              <a href={n.href}>{n.label}</a>
            </li>
          ))}
        </ul>
        <div className={s.navActions}>
          <Link href="/console/login" className={`${s.btn} ${s.btnGhost}`}>
            Sign in
          </Link>
          <Link href="/console/signup" className={`${s.btn} ${s.btnPrimary}`}>
            Get started
          </Link>
        </div>
        <button
          type="button"
          className={s.menuBtn}
          aria-expanded={open}
          aria-controls="site-mobile-menu"
          aria-label={open ? 'Close menu' : 'Open menu'}
          onClick={() => setOpen((v) => !v)}
        >
          {open ? <X size={20} aria-hidden /> : <Menu size={20} aria-hidden />}
        </button>
      </nav>
      {open && (
        <div id="site-mobile-menu" className={s.mobileMenu}>
          <ul>
            {NAV.map((n) => (
              <li key={n.href}>
                <a href={n.href} onClick={() => setOpen(false)}>
                  {n.label}
                </a>
              </li>
            ))}
          </ul>
          <div className={s.mobileMenuActions}>
            <Link href="/console/login" className={`${s.btn} ${s.btnGhost}`}>
              Sign in
            </Link>
            <Link href="/console/signup" className={`${s.btn} ${s.btnPrimary}`}>
              Get started
            </Link>
          </div>
        </div>
      )}
    </div>
  );
}
