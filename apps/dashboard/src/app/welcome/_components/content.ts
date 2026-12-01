/**
 * Copy and facts for the marketing design preview.
 * Every technical statement here is taken from the code or the evidence in docs/
 * (see docs/marketing/PRODUCT_AND_CODEBASE_AUDIT.md). Keep it that way.
 */

export const REPO_URL = 'https://github.com/TSR0705/SECURE_UPLOAD_GATEWAY';
export const DOCS = {
  quickstart: `${REPO_URL}/blob/main/docs/api/DEVELOPER_QUICKSTART.md`,
  apiReference: `${REPO_URL}/blob/main/docs/api/API_REFERENCE.md`,
  sdk: `${REPO_URL}/blob/main/docs/api/SDK_INTEGRATION.md`,
  architecture: `${REPO_URL}/blob/main/docs/architecture/SYSTEM_ARCHITECTURE.md`,
  controls: `${REPO_URL}/blob/main/docs/security/SECURITY_CONTROLS_MATRIX.md`,
  limitations: `${REPO_URL}/blob/main/docs/evidence/limitations/KNOWN_LIMITATIONS.md`,
  security: `${REPO_URL}/blob/main/SECURITY.md`,
  changelog: `${REPO_URL}/blob/main/CHANGELOG.md`,
};

export const NAV = [
  { href: '#pipeline', label: 'Product' },
  { href: '#security', label: 'Security' },
  { href: '#developers', label: 'Developers' },
  { href: '#architecture', label: 'Architecture' },
  { href: '#pricing', label: 'Pricing' },
];

/** Hero passage: the checks run by the scanner for a clean PDF under the documents preset. */
export const HERO_CHECKS = [
  { label: 'Type, magic bytes, MIME', detail: 'application/pdf' },
  { label: 'Format structure', detail: 'no active content' },
  { label: 'Archive limits', detail: 'n/a' },
  { label: 'ClamAV 1.4.6', detail: 'no signature' },
  { label: 'YARA-X rules', detail: '0 matches' },
];

export const DEMO_SHA = '9f2c41d07be35a86c1e0f4b2d9a7631c58e2f0ab94d6c3e7181b5f0c2a6de4b7';

export type Tone = 'neutral' | 'info' | 'warning' | 'critical' | 'success' | 'lime';

export interface Stage {
  id: string;
  title: string;
  body: string;
  code: string;
  status: string;
  tone: Tone;
  /** Audit action written at this step (real action names), or '' when none. */
  event: string;
}

/** The seven stages of the pipeline story, in code order. */
export const STAGES: Stage[] = [
  {
    id: 'session',
    title: 'Your server opens an upload session',
    body: 'Before a single byte is sent, the project’s policy checks the file name, declared type and size. A refused file never reaches storage. An accepted one gets a single-use, short-lived upload token.',
    code: 'POST /api/v1/upload/session\n→ 201 { sessionId, uploadToken }',
    status: 'CREATED',
    tone: 'neutral',
    event: 'upload_session.created',
  },
  {
    id: 'quarantine',
    title: 'Bytes land in quarantine, never in trusted storage',
    body: 'The upload streams into a separate quarantine bucket. The gateway computes SHA-256 on the server and records the storage version of exactly what it received.',
    code: 'PUT /api/v1/upload/{sessionId}\n→ 202 { fileId, sha256 }   status: QUARANTINED',
    status: 'QUARANTINED',
    tone: 'warning',
    event: 'upload.completed',
  },
  {
    id: 'analysis',
    title: 'Layered analysis of the stored object',
    body: 'Magic bytes against extension and MIME type, PDF active content, Office macros and external links, image trailing data, ZIP polyglots and archive limits, then ClamAV signatures and YARA-X rules.',
    code: 'checks: format · archive · clamav · yara-x\nstatus: SCANNING → SCANNED',
    status: 'SCANNING',
    tone: 'info',
    event: 'scan.completed',
  },
  {
    id: 'decision',
    title: 'A deterministic, fail-closed decision',
    body: 'Rules R1–R7 run in a fixed order. A threat outranks a scanner error; a missing required check or an error never becomes ALLOW. Every decision records the rule that fired.',
    code: 'decision: ALLOW   rule: R7   reason: ALL_CHECKS_PASSED',
    status: 'SCANNED',
    tone: 'info',
    event: 'decision.created',
  },
  {
    id: 'verify',
    title: 'Exact-artifact verification before promotion',
    body: 'The promoter re-reads the exact storage version the decision was bound to — never “latest” — and recomputes SHA-256 and size. Any difference rejects the promotion and blocks the file.',
    code: 'sha256(reread) == decision.sha256   ✓\nsize(reread)   == decision.size     ✓',
    status: 'PROMOTING',
    tone: 'info',
    event: '',
  },
  {
    id: 'encrypt',
    title: 'Encrypted with a key for this file only',
    body: 'AES-256-GCM envelope encryption with a per-file data key. The file’s identity is bound into the authenticated data, so a ciphertext cannot be swapped onto another file.',
    code: 'envelope: SUG1   cipher: AES-256-GCM   key: per-file',
    status: 'PROMOTING',
    tone: 'info',
    event: '',
  },
  {
    id: 'trusted',
    title: 'Written once into trusted storage',
    body: 'The encrypted object is written with a create-only condition, the status becomes PROMOTED and the event is appended to the hash-chained audit log. Only now may your application use the file.',
    code: 'putIfAbsent objects/<app>/<file>\nstatus: PROMOTED   audit: FILE_PROMOTED',
    status: 'PROMOTED',
    tone: 'success',
    event: 'FILE_PROMOTED',
  },
];

export const FAILURE_PATHS: { decision: string; status: string; tone: Tone; text: string }[] = [
  {
    decision: 'BLOCK',
    status: 'BLOCKED',
    tone: 'critical',
    text: 'malware or a high-severity finding',
  },
  {
    decision: 'QUARANTINE',
    status: 'IN_REVIEW',
    tone: 'warning',
    text: 'suspicious, an operator decides',
  },
  {
    decision: 'ERROR',
    status: 'ERROR',
    tone: 'critical',
    text: 'a scanner failed or a check is missing',
  },
];

export interface SimEvent {
  label: string;
  detail: string;
  tone?: Tone;
  status?: string;
}

export interface Sample {
  id: string;
  name: string;
  description: string;
  result: { status: string; tone: Tone; title: string; text: string };
  events: SimEvent[];
}

const START: SimEvent[] = [
  {
    label: 'Upload session created',
    detail: 'policy: documents · name, type and size accepted',
    status: 'CREATED',
  },
  {
    label: 'Bytes received in quarantine',
    detail: 'sha256 recorded · storage version bound',
    status: 'QUARANTINED',
    tone: 'warning',
  },
  {
    label: 'Scan job claimed',
    detail: 'scanner network has no internet route',
    status: 'SCANNING',
    tone: 'info',
  },
];

export const SAMPLES: Sample[] = [
  {
    id: 'clean',
    name: 'invoice-0142.pdf',
    description: 'A clean PDF under the documents preset.',
    result: {
      status: 'PROMOTED',
      tone: 'success',
      title: 'Promoted to trusted storage',
      text: 'All checks passed, the re-read artifact matched, and the encrypted file was written once.',
    },
    events: [
      ...START,
      {
        label: 'Type, magic bytes, MIME',
        detail: '%PDF header matches .pdf and application/pdf',
        tone: 'success',
      },
      {
        label: 'PDF structure',
        detail: 'no JavaScript, launch actions or embedded files',
        tone: 'success',
      },
      { label: 'ClamAV 1.4.6', detail: 'INSTREAM · no signature matched', tone: 'success' },
      { label: 'YARA-X', detail: '0 rule matches', tone: 'success' },
      {
        label: 'Decision: ALLOW',
        detail: 'R7 · ALL_CHECKS_PASSED',
        status: 'SCANNED',
        tone: 'lime',
      },
      {
        label: 'Exact-artifact check',
        detail: 'bound version re-read · SHA-256 and size match',
        status: 'PROMOTING',
        tone: 'success',
      },
      { label: 'Encrypted', detail: 'AES-256-GCM · SUG1 envelope · per-file key', tone: 'success' },
      {
        label: 'Written to trusted storage',
        detail: 'create-only write · audit FILE_PROMOTED',
        status: 'PROMOTED',
        tone: 'success',
      },
    ],
  },
  {
    id: 'eicar',
    name: 'notes.txt',
    description: 'Contains the EICAR anti-virus test string (harmless).',
    result: {
      status: 'BLOCKED',
      tone: 'critical',
      title: 'Blocked — kept in quarantine',
      text: 'A malware signature is a high-severity finding. R3 blocks the file; nothing is written to trusted storage.',
    },
    events: [
      ...START,
      { label: 'Type, magic bytes, MIME', detail: 'text/plain matches .txt', tone: 'success' },
      {
        label: 'ClamAV 1.4.6',
        detail: 'MALWARE_DETECTED · Eicar-Test-Signature',
        tone: 'critical',
      },
      {
        label: 'Decision: BLOCK',
        detail: 'R3 · threat finding',
        status: 'BLOCKED',
        tone: 'critical',
      },
      { label: 'Promotion not attempted', detail: 'trusted storage untouched', tone: 'neutral' },
    ],
  },
  {
    id: 'renamed',
    name: 'statement.pdf',
    description: 'A plain-text file renamed to .pdf.',
    result: {
      status: 'IN_REVIEW',
      tone: 'warning',
      title: 'Held for review',
      text: 'The content does not match the extension. R4 quarantines it until an operator allows or blocks it.',
    },
    events: [
      ...START,
      {
        label: 'Type, magic bytes, MIME',
        detail: 'MAGIC_EXTENSION_MISMATCH · no %PDF header',
        tone: 'warning',
      },
      { label: 'ClamAV 1.4.6', detail: 'no signature matched', tone: 'success' },
      {
        label: 'Decision: QUARANTINE',
        detail: 'R4 · suspicious finding',
        status: 'IN_REVIEW',
        tone: 'warning',
      },
      {
        label: 'Waiting for an operator',
        detail: 'review recorded in the audit log',
        tone: 'neutral',
      },
    ],
  },
  {
    id: 'swapped',
    name: 'contract.docx',
    description: 'Clean when scanned, then changed in quarantine before promotion.',
    result: {
      status: 'BLOCKED',
      tone: 'critical',
      title: 'Promotion rejected: SHA-256 mismatch',
      text: 'The decision was bound to the scanned bytes. The re-read did not match, so the file was blocked and 0 bytes were written.',
    },
    events: [
      ...START,
      {
        label: 'Office document checks',
        detail: 'no macros · no external relationships',
        tone: 'success',
      },
      { label: 'ClamAV 1.4.6', detail: 'no signature matched', tone: 'success' },
      {
        label: 'Decision: ALLOW',
        detail: 'R7 · bound to sha256 9f2c41…e4b7',
        status: 'SCANNED',
        tone: 'lime',
      },
      {
        label: 'Exact-artifact check',
        detail: 'HASH_MISMATCH · re-read sha256 03be7a…91c2',
        status: 'PROMOTING',
        tone: 'critical',
      },
      {
        label: 'Promotion rejected',
        detail: 'PROMOTION_REJECTED · encryption not attempted',
        status: 'BLOCKED',
        tone: 'critical',
      },
    ],
  },
];

export const CODE = {
  curl: [
    { t: 'c', v: '# 1. Open a session: the policy checks name, type and size first\n' },
    { t: 'p', v: 'curl -s -X POST "$SUG_URL/api/v1/upload/session" \\\n' },
    { t: 'p', v: '  -H "authorization: Bearer $SUG_KEY" -H "content-type: application/json" \\\n' },
    { t: 'p', v: "  -d '{" },
    {
      t: 's',
      v: '"filename":"report.pdf","declaredMime":"application/pdf",\n       "declaredSize":49357',
    },
    { t: 'p', v: "}' > session.json\n" },
    {
      t: 'p',
      v: 'SID=$(jq -r .sessionId session.json); TOKEN=$(jq -r .uploadToken session.json)\n\n',
    },
    { t: 'c', v: '# 2. Stream the bytes with the single-use upload token (lands in quarantine)\n' },
    { t: 'p', v: 'curl -s -X PUT "$SUG_URL/api/v1/upload/$SID" \\\n' },
    { t: 'p', v: '  -H "authorization: Bearer $TOKEN" -H "content-type: application/pdf" \\\n' },
    { t: 'p', v: '  --data-binary @report.pdf\n\n' },
    { t: 'c', v: '# 3. Poll until a terminal status\n' },
    {
      t: 'p',
      v: 'curl -s "$SUG_URL/api/v1/upload/$SID/status" -H "authorization: Bearer $SUG_KEY"\n',
    },
    { t: 'c', v: '# { "fileStatus": "PROMOTED", "fileId": "…", … }' },
  ],
  ts: [
    { t: 'k', v: 'import' },
    { t: 'p', v: ' { readFile } ' },
    { t: 'k', v: 'from' },
    { t: 's', v: " 'node:fs/promises'" },
    { t: 'p', v: ';\n' },
    { t: 'k', v: 'import' },
    { t: 'p', v: ' { SugClient } ' },
    { t: 'k', v: 'from' },
    { t: 's', v: " '@sug/sdk'" },
    { t: 'p', v: ';\n\n' },
    { t: 'k', v: 'const' },
    {
      t: 'p',
      v: ' sug = new SugClient({ baseUrl: process.env.SUG_URL!, apiKey: process.env.SUG_API_KEY! });\n',
    },
    { t: 'k', v: 'const' },
    { t: 'p', v: ' payload = await readFile(' },
    { t: 's', v: "'report.pdf'" },
    { t: 'p', v: ');\n\n' },
    { t: 'c', v: '// Creates the session, then streams the bytes into quarantine\n' },
    { t: 'k', v: 'const' },
    { t: 'p', v: ' upload = await sug.uploadFile({ filename: ' },
    { t: 's', v: "'report.pdf'" },
    { t: 'p', v: ', declaredMime: ' },
    { t: 's', v: "'application/pdf'" },
    { t: 'p', v: ', payload });\n\n' },
    { t: 'k', v: 'const' },
    { t: 'p', v: ' terminal = new Set([' },
    { t: 's', v: "'PROMOTED', 'BLOCKED', 'IN_REVIEW', 'ERROR', 'DELETED'" },
    { t: 'p', v: ']);\n' },
    { t: 'k', v: 'let' },
    { t: 'p', v: " status = '';\n" },
    { t: 'k', v: 'while' },
    {
      t: 'p',
      v: ' (!terminal.has(status)) {\n  await new Promise((r) => setTimeout(r, 3000));\n  status = String((await sug.getUploadSession(upload.sessionId)).fileStatus ?? ',
    },
    { t: 's', v: "''" },
    { t: 'p', v: ');\n}\n\n' },
    { t: 'c', v: '// Use the file only when it was promoted\n' },
    { t: 'k', v: 'if' },
    { t: 'p', v: ' (status === ' },
    { t: 's', v: "'PROMOTED'" },
    { t: 'p', v: ') await sug.downloadFile(upload.fileId);' },
  ],
};

export const USE_CASES = [
  {
    title: 'Products that accept documents from customers',
    body: 'Invoices, statements, contracts and forms uploaded by users before your workers parse them.',
    tags: ['documents preset', 'PDF · TXT · CSV · DOCX · XLSX'],
  },
  {
    title: 'Profile pictures and user images',
    body: 'Images checked for type mismatches and trailing data before they are served to other users.',
    tags: ['images-only preset', 'JPG · PNG · WEBP · GIF'],
  },
  {
    title: 'Archive and bulk imports',
    body: 'ZIP or TAR imports with limits on size, compression ratio, entry count, depth and path traversal.',
    tags: ['archives-strict preset', 'ZIP · TAR · GZ'],
  },
  {
    title: 'Teams that must show what happened to a file',
    body: 'Each file has its findings, the rule that decided and a hash-chained audit trail you can verify.',
    tags: ['GET /api/v1/audit/verify', 'operator dashboard'],
  },
];
