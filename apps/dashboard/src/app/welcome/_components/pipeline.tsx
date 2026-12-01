'use client';

import { useEffect, useRef, useState } from 'react';
import s from '../welcome.module.css';
import { FAILURE_PATHS, STAGES } from './content';
import { Reveal } from './fx';
import { StoryVisual } from './story-visual';

export function Pipeline() {
  const [active, setActive] = useState(0);
  const refs = useRef<(HTMLLIElement | null)[]>([]);

  useEffect(() => {
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (e.isIntersecting) setActive(Number((e.target as HTMLElement).dataset.index));
        }
      },
      { rootMargin: '-45% 0px -45% 0px' },
    );
    refs.current.forEach((el) => el && io.observe(el));
    return () => io.disconnect();
  }, []);

  return (
    <section id="pipeline" className={s.section} aria-labelledby="pipeline-title">
      <div className={s.container}>
        <Reveal className={s.sectionHead}>
          <div>
            <p className={s.eyebrow}>How a file becomes trusted</p>
            <h2 id="pipeline-title" className={s.h2} style={{ marginTop: 16 }}>
              Seven steps. No shortcuts to trusted storage.
            </h2>
          </div>
          <p className={s.body}>
            Uploading a file does not make it trusted. It becomes trusted only after analysis, a
            recorded decision and a check that the bytes being promoted are exactly the bytes that
            were analysed.
          </p>
        </Reveal>

        <div className={s.story}>
          <div className={s.storySticky}>
            <StoryVisual active={active} />
          </div>
          <ol className={s.steps}>
            {STAGES.map((st, i) => (
              <li
                key={st.id}
                ref={(el) => {
                  refs.current[i] = el;
                }}
                data-index={i}
                className={`${s.step} ${i === active ? s.stepActive : ''}`}
              >
                <span className={s.stepNum}>{String(i + 1).padStart(2, '0')} / 07</span>
                <h3 className={s.h3} style={{ fontSize: 'clamp(20px, 2.2vw, 26px)' }}>
                  {st.title}
                </h3>
                <p className={s.body}>{st.body}</p>
                <code className={s.code}>{st.code}</code>
                <div className={s.stepMobileState}>
                  <span className={`${s.status} ${s[`s-${st.tone}`]}`}>{st.status}</span>
                  {st.event && <span className={s.chip}>{st.event}</span>}
                </div>
                {st.id === 'decision' && (
                  <div className={s.branch}>
                    <div className={s.figLabel} style={{ color: 'var(--warning)' }}>
                      When the decision is not ALLOW
                    </div>
                    <ul className={s.branchList}>
                      {FAILURE_PATHS.map((f) => (
                        <li key={f.status}>
                          <span className={s.chip}>{f.decision}</span>→
                          <span className={`${s.status} ${s[`s-${f.tone}`]}`}>{f.status}</span>
                          <span>{f.text}</span>
                        </li>
                      ))}
                    </ul>
                    <p className={s.note}>
                      The file stays in quarantine. A file held IN_REVIEW can be promoted only after
                      an operator&rsquo;s recorded review allows it.
                    </p>
                  </div>
                )}
              </li>
            ))}
          </ol>
        </div>
      </div>
    </section>
  );
}
