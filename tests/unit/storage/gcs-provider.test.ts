/**
 * GcsProvider against an in-process JSON-API stub (UNIT level - see tests/fixtures/gcs-json-stub.ts).
 * Proves the provider's own logic; emulator and real-GCS runs live in tests/integration/storage.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { GcsProvider } from '@sug/storage';
import { startGcsJsonStub, type GcsJsonStub } from '../../fixtures/gcs-json-stub.js';
import { gcsProviderContract } from '../../fixtures/gcs-provider-contract.js';

describe('GcsProvider (unit, JSON-API stub)', () => {
  let stub: GcsJsonStub;
  let provider: GcsProvider;
  beforeAll(async () => {
    stub = await startGcsJsonStub();
    provider = new GcsProvider({ apiEndpoint: stub.endpoint, projectId: 'sug-unit' });
  });
  afterAll(async () => stub.close());

  gcsProviderContract(() => ({ provider, bucket: 'sug-unit-replica', prefix: 'contract' }));

  it('sends ifGenerationMatch=0 on every create', async () => {
    const before = stub.requests.length;
    await provider.putIfAbsent({
      bucket: 'sug-unit-replica',
      key: 'precondition-check',
      body: Buffer.from('x'),
    });
    const uploads = stub.requests.slice(before).filter((r) => r.path.startsWith('/upload/'));
    expect(uploads).toHaveLength(1);
    expect(uploads[0]!.query.get('ifGenerationMatch')).toBe('0');
  });

  it('reads pass the exact generation as a query parameter', async () => {
    const put = await provider.putIfAbsent({
      bucket: 'sug-unit-replica',
      key: 'gen-param',
      body: Buffer.from('y'),
    });
    const before = stub.requests.length;
    const got = await provider.getByVersion({
      bucket: 'sug-unit-replica',
      key: 'gen-param',
      versionId: put.versionId,
    });
    for await (const _ of got.body) void _;
    const reads = stub.requests.slice(before);
    expect(reads.length).toBeGreaterThan(0);
    for (const r of reads) expect(r.query.get('generation')).toBe(put.versionId);
  });

  it('a failed SHA-256 check leaves the bucket object count unchanged', async () => {
    const before = stub.objectCount('sug-unit-replica');
    await expect(
      provider.putIfAbsent({
        bucket: 'sug-unit-replica',
        key: 'mismatch-count',
        body: Buffer.from('abc'),
        checksumSha256: '0'.repeat(64),
      }),
    ).rejects.toThrow();
    expect(stub.objectCount('sug-unit-replica')).toBe(before);
  });
});
