/**
 * Year-in-review figures.
 *
 * One pure function from CVE rows to the numbers on /2026 and the homepage
 * band, so the two cannot disagree and the frozen snapshot is the same shape as
 * the live one.
 */

export interface RecapInput {
  cve_id: string;
  date_published: string | null;
  severity: string | null;
  score: number | null;
  discovery: string | null;
  credit_text: string | null;
  vendors: string | null;
  products: string | null;
  /** Date CISA listed it, or null. */
  kev_added: string | null;
  ransomware_known: number;
  vector: string | null;
  epss: number | null;
  /** 1 when the record says it groups several bugs under one CVE ID. */
  is_bundle: number;
}

/** Splunk is split out of Cisco: it is large enough to change the story alone. */
export const RECAP_GROUPS = [
  { key: 'check-point', label: 'Check Point' },
  { key: 'cisco', label: 'Cisco (without Splunk)' },
  { key: 'fortinet', label: 'Fortinet' },
  { key: 'palo-alto', label: 'Palo Alto Networks' },
  { key: 'splunk', label: 'Splunk (owned by Cisco)' },
] as const;
export type RecapGroup = (typeof RECAP_GROUPS)[number]['key'];

export interface DiscoverySplit {
  total: number;
  internal: number;
  outside: number;
  notStated: number;
}

export interface RecapKev {
  cve_id: string;
  date_published: string;
  kev_added: string;
  severity: string | null;
  score: number | null;
  vector: string | null;
  epss: number | null;
  ransomware_known: number;
  /** Days from publication to the CISA listing; negative if listed first. */
  days: number;
  vendors: string[];
  products: string[];
}

export interface Recap {
  year: number;
  /** Day the figures were taken. */
  asOf: string;
  total: number;
  critical: number;
  exploited: number;
  splunk: number;
  /** Exploited CVEs CISA had listed by the day they were published. */
  exploitedByPublication: number;
  wednesdays: number;
  months: Array<{ month: number; total: number; groups: Record<RecapGroup, number>; other: number }>;
  topDays: Array<{ date: string; n: number }>;
  discovery: DiscoverySplit;
  byGroup: Record<RecapGroup, DiscoverySplit>;
  /** CVEs whose published credit names an AI model as part of the discovery. */
  aiCredited: { total: number; mythos: number; byGroup: Partial<Record<RecapGroup, number>> };
  /** CVE IDs that each stand for several bugs. The true bug count is higher. */
  bundled: number;
  /** Exploited CVEs the vendor found itself. */
  exploitedInternal: number;
  /** Exploited CVEs someone else reported to the vendor. */
  exploitedOutside: number;
  kev: RecapKev[];
}

const list = (value: string | null) => (value ?? '').split(',').filter(Boolean);

export function groupOf(row: Pick<RecapInput, 'vendors' | 'products'>): RecapGroup | null {
  if (list(row.products).some((p) => p.startsWith('splunk'))) return 'splunk';
  const vendor = list(row.vendors)[0];
  return RECAP_GROUPS.find((g) => g.key === vendor)?.key ?? null;
}

/**
 * Does the vendor's own credit line say an AI model was used?
 *
 * Matches phrases, not a bare "AI", which would also hit researchers at
 * companies with "AI" in their name — a person's employer is not a method.
 */
export const creditsAi = (credit: string | null) =>
  /frontier ai model|claude mythos/i.test(credit ?? '');

const emptySplit = (): DiscoverySplit => ({ total: 0, internal: 0, outside: 0, notStated: 0 });

function countDiscovery(split: DiscoverySplit, discovery: string | null) {
  split.total += 1;
  if (discovery === 'INTERNAL') split.internal += 1;
  else if (discovery === 'EXTERNAL' || discovery === 'USER') split.outside += 1;
  else split.notStated += 1;
}

export function buildRecap(year: number, input: readonly RecapInput[], now: Date): Recap {
  const lastDay = `${year}-12-31`;
  const today = now.toISOString().slice(0, 10);
  const rows = input.filter((r) => r.date_published?.startsWith(`${year}-`));

  const newGroups = <T>(make: () => T) =>
    Object.fromEntries(RECAP_GROUPS.map((g) => [g.key, make()])) as Record<RecapGroup, T>;

  const months = Array.from({ length: 12 }, (_, i) => ({
    month: i + 1,
    total: 0,
    groups: newGroups(() => 0),
    other: 0,
  }));
  const days = new Map<string, number>();
  const discovery = emptySplit();
  const byGroup = newGroups(emptySplit);
  const aiCredited: Recap['aiCredited'] = { total: 0, mythos: 0, byGroup: {} };
  const kev: RecapKev[] = [];
  let critical = 0;
  let splunk = 0;
  let wednesdays = 0;
  let bundled = 0;
  let exploitedInternal = 0;
  let exploitedOutside = 0;

  for (const row of rows) {
    const date = row.date_published!.slice(0, 10);
    const group = groupOf(row);
    const month = months[Number(date.slice(5, 7)) - 1];
    month.total += 1;
    if (group) month.groups[group] += 1;
    else month.other += 1;

    days.set(date, (days.get(date) ?? 0) + 1);
    if (new Date(`${date}T00:00:00Z`).getUTCDay() === 3) wednesdays += 1;
    if (row.severity === 'CRITICAL') critical += 1;
    if (group === 'splunk') splunk += 1;
    if (row.is_bundle === 1) bundled += 1;

    countDiscovery(discovery, row.discovery);
    if (group) countDiscovery(byGroup[group], row.discovery);

    if (creditsAi(row.credit_text)) {
      aiCredited.total += 1;
      if (/mythos/i.test(row.credit_text!)) aiCredited.mythos += 1;
      if (group) aiCredited.byGroup[group] = (aiCredited.byGroup[group] ?? 0) + 1;
    }

    // Listings after 31 December belong to next year's story, and counting them
    // would move a closed year's number every time CISA adds an old CVE.
    if (row.kev_added && row.kev_added.slice(0, 10) <= lastDay) {
      if (row.discovery === 'INTERNAL') exploitedInternal += 1;
      if (row.discovery === 'EXTERNAL' || row.discovery === 'USER') exploitedOutside += 1;
      kev.push({
        cve_id: row.cve_id,
        date_published: date,
        kev_added: row.kev_added.slice(0, 10),
        severity: row.severity,
        score: row.score,
        vector: row.vector,
        epss: row.epss,
        ransomware_known: row.ransomware_known,
        days: Math.round(
          (Date.parse(row.kev_added.slice(0, 10)) - Date.parse(date)) / 86_400_000,
        ),
        vendors: list(row.vendors),
        products: list(row.products),
      });
    }
  }

  kev.sort((a, b) => b.kev_added.localeCompare(a.kev_added) || a.cve_id.localeCompare(b.cve_id));

  return {
    year,
    asOf: today < lastDay ? today : lastDay,
    total: rows.length,
    critical,
    exploited: kev.length,
    splunk,
    exploitedByPublication: kev.filter((k) => k.kev_added <= k.date_published).length,
    wednesdays,
    months,
    topDays: [...days]
      .map(([date, n]) => ({ date, n }))
      .sort((a, b) => b.n - a.n || a.date.localeCompare(b.date))
      .slice(0, 5),
    discovery,
    byGroup,
    aiCredited,
    bundled,
    exploitedInternal,
    exploitedOutside,
    kev,
  };
}

/** Percent change, rounded for prose. Null when there is nothing to divide by. */
export function growth(current: number, previous: number): number | null {
  return previous > 0 ? Math.round(((current - previous) / previous) * 100) : null;
}
