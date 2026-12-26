/**
 * Write a closed year's recap figures to src/data/recap-<year>.json.
 *
 *   npm run recap:freeze -- --db "$PWD/cybercves.sqlite" --year 2026
 *
 * Run it in the first days of January against a fresh backfill, review the
 * diff, and commit it. From then on /<year> renders the file, not the database.
 */
import { existsSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { Repository } from '@cybercves/db';
import { NodeSqliteDriver } from '@cybercves/db/drivers/node';
import { buildRecap } from '../src/lib/recap';

const { values } = parseArgs({ options: { db: { type: 'string' }, year: { type: 'string' } } });
const year = Number(values.year);
const dbPath = values.db ? resolve(values.db) : '';
if (!Number.isInteger(year) || !existsSync(dbPath)) {
  console.error('Usage: npm run recap:freeze -- --db <absolute path> --year <closed year>');
  process.exit(1);
}

const now = new Date();
if (now.getUTCFullYear() <= year) {
  console.error(`${year} has not ended yet (UTC), so its figures cannot be frozen.`);
  process.exit(1);
}

const rows = await new Repository(new NodeSqliteDriver(dbPath)).listRecapRows(year);
if (!rows.length) {
  console.error(`No ${year} CVEs in ${dbPath}.`);
  process.exit(1);
}
const recap = buildRecap(year, rows, now);
const out = fileURLToPath(new URL(`../src/data/recap-${year}.json`, import.meta.url));
writeFileSync(out, `${JSON.stringify(recap, null, 2)}\n`);
console.log(`${out}: ${recap.total} CVEs, ${recap.exploited} exploited`);
