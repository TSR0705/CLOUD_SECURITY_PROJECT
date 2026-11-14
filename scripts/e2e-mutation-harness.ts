/**
 * Adversarial Mutation Testing Harness for E2E Test Suites
 *
 * Injects deliberate defects into mock-files-service.ts and tests whether
 * apps/dashboard/tests/e2e test suites catch the defects.
 */

import * as fs from 'fs';
import * as path from 'path';
import { execSync } from 'child_process';

const TARGET_FILE = path.resolve(
  process.cwd(),
  'apps/dashboard/tests/e2e/helpers/mock-files-service.ts',
);

interface Mutation {
  id: string;
  name: string;
  targetStr: string;
  mutantStr: string;
}

const MUTATIONS: Mutation[] = [
  {
    id: 'MUT-01',
    name: '500 MB file limit check broken (relaxed to 1 GB)',
    targetStr: 'if (file.size > MAX_FILE_SIZE_BYTES) {',
    mutantStr: 'if (file.size > MAX_FILE_SIZE_BYTES * 2) {',
  },
  {
    id: 'MUT-02',
    name: 'EICAR malware is marked clean (ALLOW) instead of BLOCK',
    targetStr: `    if (lowerName.includes('eicar') || lowerName.endsWith('.com') || lowerName.endsWith('.exe')) {
      outcome = 'Malware';
      label = lowerName.includes('eicar') ? 'Malware (EICAR)' : 'Malware (Unsigned Binary)';
      decision = 'BLOCK';
      status = 'Blocked';
      this.metrics.blockedFiles += 1;
      this.metrics.totalFiles += 1;
    }`,
    mutantStr: `    if (lowerName.includes('eicar') || lowerName.endsWith('.com') || lowerName.endsWith('.exe')) {
      outcome = 'Clean';
      label = 'Clean';
      decision = 'ALLOW';
      status = 'Promoted';
      this.metrics.cleanFiles += 1;
      this.metrics.totalFiles += 1;
    }`,
  },
  {
    id: 'MUT-03',
    name: 'Upload cancellation does not abort (AbortSignal ignored)',
    targetStr: `    const checkAborted = () => {
      if (abortSignal?.aborted) {
        throw new DOMException('Upload aborted by user', 'AbortError');
      }
    };`,
    mutantStr: `    const checkAborted = () => {
      // Abort check deliberately disabled
    };`,
  },
  {
    id: 'MUT-04',
    name: 'Pagination totalPages math error (Math.floor instead of Math.ceil)',
    targetStr: 'const totalPages = Math.ceil(total / pageSize);',
    mutantStr: 'const totalPages = Math.floor(total / pageSize);',
  },
  {
    id: 'MUT-05',
    name: 'Pagination slice offset calculation off-by-one (page * pageSize instead of (page - 1) * pageSize)',
    targetStr: 'const startIndex = (page - 1) * pageSize;',
    mutantStr: 'const startIndex = page * pageSize;',
  },
  {
    id: 'MUT-06',
    name: 'Double extension check disabled',
    targetStr:
      'if (innocentExtensions.includes(secondLast) && dangerousExtensions.includes(last)) {',
    mutantStr:
      'if (false && innocentExtensions.includes(secondLast) && dangerousExtensions.includes(last)) {',
  },
  {
    id: 'MUT-07',
    name: '0-byte empty file check disabled',
    targetStr: 'if (file.size === 0) {',
    mutantStr: 'if (false && file.size === 0) {',
  },
  {
    id: 'MUT-08',
    name: 'Path traversal filename sanitization stripped (returns raw name)',
    targetStr: `export function sanitizeFileName(name: string): string {
  // Strip path traversal attempts (e.g. ../../etc/passwd -> passwd)
  let clean = name.replace(/^[a-zA-Z]:[/\\\\]/, ''); // remove drive letter
  clean = clean.split(/[/\\\\]/).pop() || name;
  return clean.trim();
}`,
    mutantStr: `export function sanitizeFileName(name: string): string {
  return name;
}`,
  },
  {
    id: 'MUT-09',
    name: 'Telemetry invariant broken (cleanFiles counter does not increment)',
    targetStr: `    } else {
      outcome = 'Clean';
      label = 'Clean';
      decision = 'ALLOW';
      status = 'Promoted';
      this.metrics.cleanFiles += 1;
      this.metrics.totalFiles += 1;
    }`,
    mutantStr: `    } else {
      outcome = 'Clean';
      label = 'Clean';
      decision = 'ALLOW';
      status = 'Promoted';
      // this.metrics.cleanFiles += 1;
      this.metrics.totalFiles += 1;
    }`,
  },
  {
    id: 'MUT-10',
    name: '5-Stage pipeline skips Quarantine stage',
    targetStr: `    const stages: Array<{ stage: PipelineStage; percentage: number; text: string }> = [
      { stage: 'upload', percentage: 20, text: \`\${file.name} • Uploading to gateway...\` },
      { stage: 'quarantine', percentage: 40, text: \`\${file.name} • Moving to quarantine isolation...\` },
      { stage: 'scan', percentage: 70, text: \`\${file.name} • Deep scanning with ClamAV & YARA...\` },
      { stage: 'decision', percentage: 90, text: \`\${file.name} • Evaluating policy engine rules...\` },
      { stage: 'promote', percentage: 100, text: \`\${file.name} • Finalizing promotion...\` },
    ];`,
    mutantStr: `    const stages: Array<{ stage: PipelineStage; percentage: number; text: string }> = [
      { stage: 'upload', percentage: 20, text: \`\${file.name} • Uploading to gateway...\` },
      { stage: 'scan', percentage: 70, text: \`\${file.name} • Deep scanning with ClamAV & YARA...\` },
      { stage: 'decision', percentage: 90, text: \`\${file.name} • Evaluating policy engine rules...\` },
      { stage: 'promote', percentage: 100, text: \`\${file.name} • Finalizing promotion...\` },
    ];`,
  },
];

interface MutationResult {
  id: string;
  name: string;
  caught: boolean;
  failedTestCount: number;
  outputSnippet: string;
}

async function runMutationHarness() {
  const originalContent = fs.readFileSync(TARGET_FILE, 'utf-8');
  console.log(`[Mutation Harness] Target file: ${TARGET_FILE}`);
  console.log(`[Mutation Harness] Running ${MUTATIONS.length} deliberate mutations...\n`);

  const results: MutationResult[] = [];

  for (const m of MUTATIONS) {
    console.log(`----------------------------------------------------------------`);
    console.log(`Testing [${m.id}]: ${m.name}`);

    if (!originalContent.includes(m.targetStr)) {
      console.error(`[ERROR] Target string for ${m.id} not found in target file!`);
      results.push({
        id: m.id,
        name: m.name,
        caught: false,
        failedTestCount: -1,
        outputSnippet: 'Target string not found in target file',
      });
      continue;
    }

    const mutatedContent = originalContent.replace(m.targetStr, m.mutantStr);
    fs.writeFileSync(TARGET_FILE, mutatedContent, 'utf-8');

    let exitCode = 0;
    let output = '';

    try {
      output = execSync(
        'pnpm vitest run apps/dashboard/tests/e2e/tier1-feature-coverage.test.ts apps/dashboard/tests/e2e/tier2-boundary-corner.test.ts apps/dashboard/tests/e2e/tier3-cross-feature.test.ts apps/dashboard/tests/e2e/tier4-scenarios.test.ts',
        {
          encoding: 'utf-8',
          stdio: ['pipe', 'pipe', 'pipe'],
          cwd: process.cwd(),
        },
      );
    } catch (err: unknown) {
      const execError = err as { status?: number; stdout?: string; stderr?: string };
      exitCode = execError.status ?? 1;
      output = (execError.stdout ?? '') + '\n' + (execError.stderr ?? '');
    } finally {
      // ALWAYS restore original file immediately
      fs.writeFileSync(TARGET_FILE, originalContent, 'utf-8');
    }

    const caught = exitCode !== 0;
    // Extract failed test count from output
    const match = output.match(/(\d+)\s+failed/);
    const failedTestCount = match ? parseInt(match[1], 10) : caught ? 1 : 0;

    // Grab a short snippet of the failure
    const lines = output
      .split('\n')
      .filter((l) => l.includes('FAIL') || l.includes('AssertionError') || l.includes('✕'));
    const snippet = lines.slice(0, 3).join(' | ').trim();

    results.push({
      id: m.id,
      name: m.name,
      caught,
      failedTestCount,
      outputSnippet:
        snippet || (caught ? 'Tests failed as expected' : 'NO TESTS FAILED (SURVIVED!)'),
    });

    console.log(
      `Result: ${caught ? 'CAUGHT (PASS)' : 'SURVIVED (FAIL!)'} - ${failedTestCount} tests failed`,
    );
    if (snippet) {
      console.log(`Snippet: ${snippet}`);
    }
  }

  // Double-check original is restored
  fs.writeFileSync(TARGET_FILE, originalContent, 'utf-8');
  console.log(`\n================================================================`);
  console.log(`MUTATION HARNESS SUMMARY`);
  console.log(`================================================================`);
  let caughtCount = 0;
  for (const r of results) {
    const status = r.caught ? 'CAUGHT' : 'SURVIVED';
    if (r.caught) caughtCount++;
    console.log(
      `${r.id} | ${status.padEnd(8)} | Failed tests: ${r.failedTestCount.toString().padStart(2)} | ${r.name}`,
    );
  }
  console.log(`----------------------------------------------------------------`);
  console.log(
    `Mutation Score: ${caughtCount} / ${results.length} (${((caughtCount / results.length) * 100).toFixed(1)}%)`,
  );
  console.log(`================================================================\n`);
}

runMutationHarness().catch((err) => {
  console.error('Fatal error in mutation harness:', err);
  process.exit(1);
});
