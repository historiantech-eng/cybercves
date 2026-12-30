import { describe, expect, it } from 'vitest';
import { buildRecap, creditsAi, groupOf, type RecapInput } from '../src/lib/recap';

const row = (over: Partial<RecapInput>): RecapInput => ({
  cve_id: 'CVE-2026-1',
  date_published: '2026-11-11T17:00:00.000Z',
  severity: 'HIGH',
  score: 8,
  discovery: null,
  credit_text: null,
  vendors: 'fortinet',
  products: 'fortinet-fortios',
  kev_added: null,
  ransomware_known: 0,
  vector: null,
  epss: null,
  is_bundle: 0,
  ...over,
});
const JAN = new Date('2027-01-05T00:00:00Z');

describe('buildRecap', () => {
  it('counts acquired brands under their owner', () => {
    const recap = buildRecap(2026, [
      row({ vendors: 'cisco', products: 'splunk-soar' }),
      row({ vendors: 'cisco', products: 'cisco-ise' }),
      row({ vendors: 'fortinet', products: 'fortinet-fortisiem' }),
    ], JAN);
    expect(recap.byGroup.cisco.total).toBe(2);
    expect(recap.byGroup.fortinet.total).toBe(1);
    expect(groupOf({ vendors: null })).toBeNull();
  });

  it('ignores KEV listings made after the year closed', () => {
    const recap = buildRecap(2026, [
      row({ kev_added: '2026-12-31' }),
      row({ cve_id: 'CVE-2026-2', kev_added: '2027-01-02' }),
    ], JAN);
    expect(recap.exploited).toBe(1);
    expect(recap.asOf).toBe('2026-12-31');
  });

  it('leaves CVEs with no tracked product out of every figure', () => {
    const recap = buildRecap(2026, [
      row({}),
      row({ vendors: 'cisco', products: 'splunk-soar' }),
      row({
        vendors: null,
        products: null,
        severity: 'CRITICAL',
        discovery: 'INTERNAL',
        kev_added: '2026-02-01',
        date_published: '2026-01-02T00:00:00Z',
      }),
    ], JAN);
    expect(recap).toMatchObject({ total: 2, critical: 0, exploited: 0 });
    expect(recap.discovery).toMatchObject({ total: 2, internal: 0 });
    expect(recap.months[0].total).toBe(0);
    for (const m of recap.months) {
      expect(Object.values(m.groups).reduce((a, b) => a + b, 0)).toBe(m.total);
    }
    expect(recap.months.reduce((a, m) => a + m.total, 0)).toBe(recap.total);
  });

  it('keeps unattributed CVEs out of both discovery sides', () => {
    const recap = buildRecap(2026, [
      row({ discovery: 'INTERNAL' }),
      row({ discovery: 'USER' }),
      row({ discovery: 'UNKNOWN' }),
      row({}),
    ], JAN);
    expect(recap.discovery).toEqual({ total: 4, internal: 1, outside: 1, notStated: 2 });
  });
});

describe('creditsAi', () => {
  it('matches a stated method, not an employer with AI in its name', () => {
    expect(creditsAi('X of Fortinet with the use of the frontier AI model: Claude Mythos.')).toBe(true);
    expect(creditsAi('Reported with the use of frontier AI models.')).toBe(true);
    expect(creditsAi('Thanks to a researcher from Hacktron AI and Horizon3.ai')).toBe(false);
    expect(creditsAi(null)).toBe(false);
  });
});
