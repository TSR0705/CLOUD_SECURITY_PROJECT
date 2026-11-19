import { describe, it, expect } from 'vitest';
import {
  extensionsForTypes,
  formatBytes,
  getFileTypeCategory,
  formatShortSha256,
} from '@/lib/files/file-utils';

describe('file utils', () => {
  it('maps policy file-type labels to picker extensions', () => {
    expect(extensionsForTypes(['PDF', 'JPG'], ['.TOML', 'yaml'])).toEqual([
      '.pdf',
      '.jpg',
      '.jpeg',
      '.toml',
      '.yaml',
    ]);
    expect(extensionsForTypes(['UNKNOWN'])).toEqual([]);
  });
  it('formats sizes and short hashes', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(10 * 1024 * 1024)).toBe('10 MB');
    expect(formatBytes(1536)).toBe('1.5 KB');
    expect(formatShortSha256('a'.repeat(64))).toBe('aaaaaa...aaaa');
  });
  it('buckets file names into the table icon categories', () => {
    expect(getFileTypeCategory('x.PDF')).toBe('pdf');
    expect(getFileTypeCategory('budget.csv')).toBe('xlsx');
    expect(getFileTypeCategory('noext')).toBe('other');
  });
});
