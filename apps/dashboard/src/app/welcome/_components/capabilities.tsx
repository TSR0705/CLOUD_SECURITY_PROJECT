import s from '../welcome.module.css';
import { DEMO_SHA } from './content';
import { Reveal, SpotCard } from './fx';

const RULES = [
  ['R1', 'Result identity'],
  ['R2', 'Missing check / error'],
  ['R3', 'Threat'],
  ['R4', 'Suspicious'],
  ['R5', 'CDR required'],
  ['R6', 'Risk threshold'],
  ['R7', 'All checks passed'],
];

const LAYERS = [
  ['Policy pre-check', 'name · type · size'],
  ['Type consistency', 'magic bytes · MIME · extension'],
  ['Format checks', 'PDF · DOCX/XLSX/PPTX · PNG/JPEG/GIF'],
  ['Archive limits', 'size · ratio · entries · depth'],
  ['ClamAV', '1.4.6 · INSTREAM'],
  ['YARA-X', '1.20 · 6 rules'],
];

export function Capabilities() {
  return (
    <section id="security" className={s.section} aria-labelledby="security-title">
      <div className={s.container}>
        <Reveal>
          <p className={s.statement} id="security-title">
            Four commitments, each backed by code and evidence.{' '}
            <span>
              Verify the exact artifact. Protect trusted storage with quarantine. Control outcomes
              with deterministic rules. Prove what happened with a verifiable audit trail.
            </span>
          </p>
        </Reveal>

        <div className={s.bento} style={{ marginTop: 'clamp(40px, 6vw, 72px)' }}>
          {/* 1. Exact-artifact verification (lead card) */}
          <SpotCard className={`${s.card} ${s.span2} ${s.gridBg}`}>
            <div className={s.figLabel}>Verify · exact-artifact binding</div>
            <div className={s.cardText}>
              <h3 className={s.h3}>The decision is bound to the bytes, not to a file name.</h3>
              <p className={s.body}>
                Before promotion the exact storage version is re-read and its SHA-256 and size
                recomputed. A swapped or changed object is rejected, the file is blocked and nothing
                is written.
              </p>
            </div>
            <ol className={s.layers} style={{ marginTop: 8 }}>
              <li>
                <span>1 · Re-read the bound storage version</span>
                <span>never &ldquo;latest&rdquo;</span>
              </li>
              <li>
                <span>2 · Recompute SHA-256 and size</span>
                <span>streamed, before encryption</span>
              </li>
              <li>
                <span>3 · Compare with the decision</span>
                <span>timing-safe</span>
              </li>
            </ol>
            <div className={`${s.cardVisual} ${s.compare}`}>
              <div className={s.compareRow}>
                <span className={s.compareKey}>decision.sha256</span>
                <span className={s.hash} style={{ color: 'var(--text)' }}>
                  {DEMO_SHA}
                </span>
                <span className={`${s.status} ${s['s-neutral']}`}>bound</span>
              </div>
              <div className={s.compareRow}>
                <span className={s.compareKey}>reread.sha256</span>
                <span className={`${s.hash} ${s.hashMatch}`}>{DEMO_SHA}</span>
                <span className={`${s.status} ${s['s-lime']}`}>match</span>
              </div>
              <div className={s.mismatch}>
                <span className={`${s.status} ${s['s-critical']}`}>HASH_MISMATCH</span>
                <span>
                  → status BLOCKED · audit PROMOTION_REJECTED · 0 bytes written to trusted storage
                </span>
              </div>
            </div>
          </SpotCard>

          {/* 2. Quarantine first */}
          <SpotCard className={s.card}>
            <div className={s.figLabel}>Protect · quarantine first</div>
            <div className={s.cardText}>
              <h3 className={s.h3}>Uploads never write to trusted storage.</h3>
              <p className={s.body}>
                The API can only write to quarantine. Only the promoter can write to the clean
                bucket, and only once per object.
              </p>
            </div>
            <div className={`${s.cardVisual} ${s.buckets}`}>
              <div className={s.bucket}>
                <b>quarantine</b>
                <span>API · write</span>
              </div>
              <div className={s.arrow}>
                promoter
                <br />→
              </div>
              <div className={`${s.bucket} ${s.bucketClean}`}>
                <b>trusted</b>
                <span>create-only</span>
              </div>
            </div>
          </SpotCard>

          {/* 3. Layered analysis */}
          <SpotCard className={`${s.card}`}>
            <div className={s.figLabel}>Protect · layered analysis</div>
            <div className={s.cardText}>
              <h3 className={s.h3}>More than one antivirus engine.</h3>
              <p className={s.body}>
                Structural checks catch disguised and malformed files that signature scanners miss;
                signatures and rules catch known threats.
              </p>
            </div>
            <ul className={`${s.cardVisual} ${s.layers}`}>
              {LAYERS.map(([a, b]) => (
                <li key={a}>
                  <span>{a}</span>
                  <span>{b}</span>
                </li>
              ))}
            </ul>
          </SpotCard>

          {/* 4. Deterministic decisions */}
          <SpotCard className={`${s.card} ${s.span2lg}`}>
            <div className={s.figLabel}>Control · deterministic, fail-closed</div>
            <div className={s.cardText}>
              <h3 className={s.h3}>Same inputs, same decision. Errors never become ALLOW.</h3>
              <p className={s.body}>
                A pure rule engine evaluates R1–R7 in a fixed order and records the rule that fired.
                Tested with 100 % branch coverage and a 10,000-case property test.
              </p>
            </div>
            <div className={`${s.cardVisual} ${s.rulesWrap}`}>
              <div className={s.rules}>
                {RULES.map(([id, label]) => (
                  <div key={id} className={s.rule}>
                    <b>{id}</b>
                    <span>{label}</span>
                  </div>
                ))}
              </div>
            </div>
          </SpotCard>

          {/* 5. Encryption */}
          <SpotCard className={s.card}>
            <div className={s.figLabel}>Protect · encryption at rest</div>
            <div className={s.cardText}>
              <h3 className={s.h3}>A key for every file.</h3>
              <p className={s.body}>
                AES-256-GCM envelope with a per-file data key; the file&rsquo;s identity is bound
                into the authenticated data.
              </p>
            </div>
            <div className={`${s.cardVisual} ${s.envelope}`} aria-label="SUG1 envelope layout">
              <span className={s.envMagic}>SUG1 header</span>
              <span>wrapped key</span>
              <span>GCM tag</span>
              <span className={s.envCipher}>ciphertext</span>
            </div>
          </SpotCard>

          {/* 6. Audit */}
          <SpotCard className={`${s.card} ${s.span2}`}>
            <div className={s.figLabel}>Prove · tamper-evident audit</div>
            <div
              style={{
                display: 'grid',
                gap: 20,
                gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))',
              }}
            >
              <div className={s.cardText}>
                <h3 className={s.h3}>Every step leaves evidence you can check.</h3>
                <p className={s.body}>
                  Append-only events, each hashed with the one before, with signed checkpoints. One
                  call verifies the whole chain.
                </p>
                <code className={s.code} style={{ marginTop: 8 }}>
                  GET /api/v1/audit/verify → valid
                </code>
              </div>
              <div className={s.chain}>
                {[
                  ['upload.completed', '4be1…c09a', '7d3f…12e8'],
                  ['decision.created', '7d3f…12e8', 'a91c…5f40'],
                  ['FILE_PROMOTED', 'a91c…5f40', '0e6b…d3a7'],
                ].map(([ev, prev, hash], i) => (
                  <div key={ev}>
                    {i > 0 && <div className={s.link} aria-hidden="true" />}
                    <div className={s.block}>
                      <span>event</span>
                      <b>{ev}</b>
                      <span>prev</span>
                      <span>{prev}</span>
                      <span>hash</span>
                      <span style={{ color: 'var(--lime)' }}>{hash}</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </SpotCard>
        </div>
        <p className={s.note} style={{ marginTop: 16 }}>
          Not included today: content disarm and reconstruction, behavioural sandboxing, KMS-held
          keys. See the{' '}
          <a
            href="https://github.com/TSR0705/SECURE_UPLOAD_GATEWAY/blob/main/docs/security/SECURITY_CONTROLS_MATRIX.md"
            style={{ textDecoration: 'underline' }}
          >
            security controls matrix
          </a>
          .
        </p>
      </div>
    </section>
  );
}
