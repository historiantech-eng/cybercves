import { describe, expect, it } from 'vitest';
import { defaultYear, formatPace, recapYear } from '../src/lib/new-year';

const at = (iso: string) => new Date(iso);

describe('recap window', () => {
  it('opens at midnight UTC on 1 January and closes after the 15th', () => {
    expect(recapYear(at('2026-12-31T23:59:59Z'))).toBeNull();
    expect(recapYear(at('2027-01-01T00:00:00Z'))).toBe(2026);
    expect(recapYear(at('2027-01-15T23:59:59Z'))).toBe(2026);
    expect(recapYear(at('2027-01-16T00:00:00Z'))).toBeNull();
  });

  it('holds panels on the closed year only inside the window', () => {
    expect(defaultYear(at('2026-12-31T12:00:00Z'))).toBe(2026);
    expect(defaultYear(at('2027-01-02T12:00:00Z'))).toBe(2026);
    expect(defaultYear(at('2027-01-16T00:00:00Z'))).toBe(2027);
  });
});

describe('formatPace', () => {
  it('withholds a percentage on a tiny base', () => {
    expect(formatPace(5, 0)).toBe('Too early');
    expect(formatPace(5, 3)).toBe('Too early');
  });
  it('signs the change otherwise', () => {
    expect(formatPace(1149, 570)).toBe('+101.6%');
    expect(formatPace(50, 100)).toBe('-50.0%');
  });
});
