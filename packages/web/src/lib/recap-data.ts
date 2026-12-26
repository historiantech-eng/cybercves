import type { Recap } from './recap';
import { buildRecap } from './recap';
import { NOW, db } from './data';

/**
 * Snapshots written by `npm run recap:freeze`. Once one is committed, the page
 * stops recomputing: a closed year should not drift when a record is rescored
 * or withdrawn in March.
 */
const frozen = import.meta.glob<{ default: Recap }>('../data/recap-*.json', { eager: true });

const cache = new Map<number, Promise<Recap | null>>();

export function loadRecap(year: number): Promise<Recap | null> {
  let hit = cache.get(year);
  if (!hit) {
    hit = (async () => {
      const snapshot = frozen[`../data/recap-${year}.json`];
      if (snapshot) return snapshot.default;
      const repo = db();
      if (!repo) return null;
      const rows = await repo.listRecapRows(year);
      return rows.length ? buildRecap(year, rows, NOW) : null;
    })();
    cache.set(year, hit);
  }
  return hit;
}
