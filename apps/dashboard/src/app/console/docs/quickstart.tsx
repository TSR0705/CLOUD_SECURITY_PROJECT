'use client';

import React from 'react';
import { Panel } from '../../../components/console/ui';

function Code({ children }: { children: string }) {
  return (
    <pre className="overflow-x-auto rounded-sm bg-[var(--color-bg)] p-4 font-mono text-xs leading-relaxed">
      <code>{children}</code>
    </pre>
  );
}

/** Copy-paste integration guide. Uses only endpoints that exist in this build. */
export function QuickStart({ projectName }: { projectName?: string }) {
  const base = typeof window === 'undefined' ? 'https://<your-sug-host>' : window.location.origin;
  return (
    <div className="space-y-6">
      <Panel
        title="Three kinds of credentials — keep them apart"
        description={projectName ? `Integrating “${projectName}”.` : undefined}
      >
        <ul className="list-disc space-y-1 pl-5 text-sm">
          <li>
            <b>Your console sign-in</b> — for this website only.
          </li>
          <li>
            <b>SUG API key</b> (<code>sug_xxxxxxxx_…</code>) — your server uses it to create upload
            sessions and read results. Keep it on the server.
          </li>
          <li>
            <b>Upload token</b> — short-lived, one session only; safe to hand to a browser for the
            actual upload.
          </li>
          <li>
            You never give SUG cloud-storage credentials: during the beta, files are stored in the
            platform&apos;s AWS S3 buckets (quarantine → encrypted trusted storage).
          </li>
        </ul>
      </Panel>
      <Panel
        title="1. Create an upload session (server)"
        description="The policy is checked before any byte is accepted."
      >
        <Code>{`curl -X POST ${base}/api/v1/upload/session \\
  -H "Authorization: Bearer $SUG_API_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"filename":"invoice.pdf","declaredSize":48213,"declaredMime":"application/pdf"}'
# → 201 { "sessionId": "...", "uploadToken": "...", "expiresInSeconds": ..., "policy": {...} }`}</Code>
      </Panel>
      <Panel
        title="2. Upload the bytes (server or browser)"
        description="Raw bytes only; multipart bodies are refused."
      >
        <Code>{`curl -X PUT ${base}/api/v1/upload/$SESSION_ID \\
  -H "Authorization: Bearer $UPLOAD_TOKEN" \\
  -H "Content-Type: application/octet-stream" \\
  --data-binary @invoice.pdf
# → 202 { "fileId": "...", "status": "QUARANTINED", ... }`}</Code>
      </Panel>
      <Panel
        title="3. Follow the security decision"
        description="Poll until the file is PROMOTED (clean), BLOCKED or IN_REVIEW. Webhooks are not available yet."
      >
        <Code>{`curl ${base}/api/v1/upload/$SESSION_ID/status -H "Authorization: Bearer $SUG_API_KEY"`}</Code>
      </Panel>
      <Panel title="4. Download an approved file (server, key needs the read scope)">
        <Code>{`curl ${base}/api/v1/files/$FILE_ID -H "Authorization: Bearer $SUG_API_KEY" -o invoice.pdf`}</Code>
        <p className="mt-2 text-sm text-[var(--color-text-secondary)]">
          Only PROMOTED files can be downloaded; SUG decrypts them on the way out and re-checks
          their integrity.
        </p>
      </Panel>
      <Panel title="TypeScript">
        <Code>{`import { SugClient } from '@sug/sdk'; // in this repository: packages/sdk (not yet on npm)

const sug = new SugClient({ baseUrl: '${base}', apiKey: process.env.SUG_API_KEY! });
const session = await sug.createUploadSession({ filename: 'invoice.pdf', declaredSize: buf.length, declaredMime: 'application/pdf' });
const result = await sug.upload(session.sessionId, session.uploadToken, buf);
console.log(result.fileId, result.status);`}</Code>
        <p className="mt-2 text-xs text-[var(--color-text-secondary)]">
          Check the exact client options in packages/sdk/src/client.ts before use.
        </p>
      </Panel>
      <Panel title="Test files">
        <p className="text-sm">
          Use a harmless PDF for a clean result and the standard EICAR anti-virus test string (saved
          as a .txt in a project whose policy allows text) to see a BLOCKED decision. Never upload
          real malware.
        </p>
      </Panel>
    </div>
  );
}
