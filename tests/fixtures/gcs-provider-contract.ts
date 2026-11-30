/**
 * Behavioural contract every GcsProvider target must satisfy (stub, fake-gcs-server, real GCS).
 * Each case writes under a fresh random key, so it never touches existing objects and is safe on
 * a write-once / retention-locked bucket. Nothing is deleted.
 */
import { randomUUID, createHash } from 'node:crypto';
import { Readable } from 'node:stream';
import { expect, it } from 'vitest';
import { AlreadyExists, InvalidRequest, VersionMissing, NotFound } from '@sug/storage';
import type { GcsProvider } from '@sug/storage';

async function readAll(r: NodeJS.ReadableStream): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const c of r) chunks.push(Buffer.from(c as Buffer));
  return Buffer.concat(chunks);
}

export function gcsProviderContract(
  ctx: () => { provider: GcsProvider; bucket: string; prefix: string },
): void {
  const key = (): string => `${ctx().prefix}/${randomUUID()}.bin`;

  it('GCS-P1: putIfAbsent creates the object and returns its generation, SHA-256 and size', async () => {
    const { provider, bucket } = ctx();
    const body = Buffer.from(`sug gcs contract ${randomUUID()}`);
    const k = key();
    const put = await provider.putIfAbsent({
      bucket,
      key: k,
      body,
      contentType: 'application/octet-stream',
    });
    expect(put.versionId).toMatch(/^[1-9][0-9]*$/);
    expect(put.sha256).toBe(createHash('sha256').update(body).digest('hex'));
    expect(put.size).toBe(body.length);
    const head = await provider.head({ bucket, key: k, versionId: put.versionId });
    expect(head.versionId).toBe(put.versionId);
    expect(head.contentLength).toBe(body.length);
  });

  it('GCS-P2: a second putIfAbsent on the same key is rejected (write-once) and the original is unchanged', async () => {
    const { provider, bucket } = ctx();
    const k = key();
    const first = await provider.putIfAbsent({ bucket, key: k, body: Buffer.from('original') });
    await expect(
      provider.putIfAbsent({ bucket, key: k, body: Buffer.from('replacement') }),
    ).rejects.toBeInstanceOf(AlreadyExists);
    const got = await provider.getByVersion({ bucket, key: k, versionId: first.versionId });
    expect((await readAll(got.body)).toString()).toBe('original');
  });

  it('GCS-P3: a streamed body is hashed while uploading', async () => {
    const { provider, bucket } = ctx();
    const parts = [Buffer.from('part-one;'), Buffer.from('part-two;'), Buffer.alloc(70_000, 7)];
    const all = Buffer.concat(parts);
    const put = await provider.putIfAbsent({ bucket, key: key(), body: Readable.from(parts) });
    expect(put.sha256).toBe(createHash('sha256').update(all).digest('hex'));
    expect(put.size).toBe(all.length);
  });

  it('GCS-P4: a declared SHA-256 that does not match the bytes fails and creates NO object', async () => {
    const { provider, bucket } = ctx();
    const k = key();
    const wrong = createHash('sha256').update('something else').digest('hex');
    await expect(
      provider.putIfAbsent({
        bucket,
        key: k,
        body: Readable.from([Buffer.from('actual bytes')]),
        checksumSha256: wrong,
      }),
    ).rejects.toBeInstanceOf(InvalidRequest);
    await expect(provider.head({ bucket, key: k })).rejects.toBeInstanceOf(NotFound);
  });

  it('GCS-P5: a declared contentLength that does not match fails and creates NO object', async () => {
    const { provider, bucket } = ctx();
    const k = key();
    await expect(
      provider.putIfAbsent({
        bucket,
        key: k,
        body: Readable.from([Buffer.from('12345')]),
        contentLength: 9,
      }),
    ).rejects.toBeInstanceOf(InvalidRequest);
    await expect(provider.head({ bucket, key: k })).rejects.toBeInstanceOf(NotFound);
  });

  it('GCS-P6: getByVersion returns exactly the requested generation', async () => {
    const { provider, bucket } = ctx();
    const k = key();
    const body = Buffer.from(`exact generation ${randomUUID()}`);
    const put = await provider.putIfAbsent({ bucket, key: k, body });
    const got = await provider.getByVersion({ bucket, key: k, versionId: put.versionId });
    expect(got.versionId).toBe(put.versionId);
    expect(await readAll(got.body)).toEqual(body);
  });

  it('GCS-P7: a wrong generation is VersionMissing - never a fallback to the live object', async () => {
    const { provider, bucket } = ctx();
    const k = key();
    const put = await provider.putIfAbsent({ bucket, key: k, body: Buffer.from('live object') });
    const other = (BigInt(put.versionId) + 1n).toString();
    await expect(
      provider.getByVersion({ bucket, key: k, versionId: other }),
    ).rejects.toBeInstanceOf(VersionMissing);
  });

  it('GCS-P8: empty or non-numeric generations are rejected before any request', async () => {
    const { provider, bucket } = ctx();
    await expect(provider.getByVersion({ bucket, key: 'x', versionId: '' })).rejects.toBeInstanceOf(
      InvalidRequest,
    );
    await expect(
      provider.getByVersion({ bucket, key: 'x', versionId: 'null' }),
    ).rejects.toBeInstanceOf(InvalidRequest);
    await expect(
      provider.getByVersion({ bucket, key: 'x', versionId: '-1' }),
    ).rejects.toBeInstanceOf(InvalidRequest);
  });
}
