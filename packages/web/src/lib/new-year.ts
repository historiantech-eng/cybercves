/**
 * The year boundary, in one place.
 *
 * For the first fortnight of January the site has two jobs that pull apart: the
 * hero counter must reset to the new year, and every other panel must not go
 * blank or draw a chart out of one CVE. Until RECAP_LAST_DAY the panels default
 * to the year that just closed, and the recap band is shown.
 *
 * All dates are UTC, because the counter's year is.
 */

/** Last day in January, inclusive, that the recap band and the held year apply. */
export const RECAP_LAST_DAY = 15;

/** The year being recapped if `now` falls in the window, otherwise null. */
export function recapYear(now: Date): number | null {
  return now.getUTCMonth() === 0 && now.getUTCDate() <= RECAP_LAST_DAY
    ? now.getUTCFullYear() - 1
    : null;
}

/** The year a panel should open on. Same as the calendar year outside the window. */
export function defaultYear(now: Date): number {
  return recapYear(now) ?? now.getUTCFullYear();
}

/**
 * Below this many CVEs by the same date last year, a percentage is noise: one
 * vendor's patch day landing a week earlier would swing it by hundreds of points.
 */
export const MIN_PACE_BASE = 25;

export function formatPace(current: number, previous: number): string {
  if (previous < MIN_PACE_BASE) return 'Too early';
  const delta = ((current - previous) / previous) * 100;
  return `${delta >= 0 ? '+' : ''}${delta.toFixed(1)}%`;
}
