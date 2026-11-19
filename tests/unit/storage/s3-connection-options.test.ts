import { describe, it, expect } from 'vitest';
import {
  isAwsS3Endpoint,
  resolveS3ConnectionOptions,
  usesAwsProfileCredentials,
} from '../../../packages/storage/src/s3-provider.js';

describe('P25 S3 connection options', () => {
  it('recognises AWS endpoints', () => {
    expect(isAwsS3Endpoint(undefined)).toBe(true);
    expect(isAwsS3Endpoint('https://s3.ap-southeast-2.amazonaws.com')).toBe(true);
    expect(isAwsS3Endpoint('http://127.0.0.1:4566')).toBe(false);
    expect(isAwsS3Endpoint('http://localstack:4566')).toBe(false);
    expect(isAwsS3Endpoint('https://evil-amazonaws.com.example')).toBe(false);
    expect(isAwsS3Endpoint('not a url')).toBe(false);
  });

  it('local stack: static keys and path-style addressing', () => {
    const o = resolveS3ConnectionOptions({
      endpoint: 'http://127.0.0.1:4566',
      region: 'us-east-1',
      accessKeyId: 'sug-api-key',
      secretAccessKey: 'local-secret',
      env: {},
    });
    expect(o.credentials).toEqual({ accessKeyId: 'sug-api-key', secretAccessKey: 'local-secret' });
    expect(o.forcePathStyle).toBe(true);
  });

  it('AWS with profile: no static keys (SDK chain assumes the role), virtual-hosted style', () => {
    const env = { SUG_AWS_CREDENTIAL_SOURCE: 'profile', AWS_PROFILE: 'sug-scanner' };
    expect(usesAwsProfileCredentials(env)).toBe(true);
    const o = resolveS3ConnectionOptions({
      endpoint: 'https://s3.ap-southeast-2.amazonaws.com',
      region: 'ap-southeast-2',
      accessKeyId: 'test',
      secretAccessKey: 'test',
      env,
    });
    expect(o.credentials).toBeUndefined();
    expect(o.forcePathStyle).toBe(false);
    expect(o.region).toBe('ap-southeast-2');
  });

  it('profile mode without AWS_PROFILE is refused instead of silently using other credentials', () => {
    expect(() =>
      resolveS3ConnectionOptions({
        endpoint: 'https://s3.ap-southeast-2.amazonaws.com',
        env: { SUG_AWS_CREDENTIAL_SOURCE: 'profile' },
      }),
    ).toThrow(/AWS_PROFILE/);
  });
});
