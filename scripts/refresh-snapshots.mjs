import { writeFile } from 'node:fs/promises';
import { fetchAdvisories, fetchReleases } from '../extension/sources.mjs';

const catalogs = await Promise.all([
  ['advisories', fetchAdvisories],
  ['releases', fetchReleases],
].map(async ([name, load]) => ({ name, data: await load(), at: new Date().toISOString() })));

await Promise.all(catalogs.map(async ({ name, at, data }) => {
  const file = new URL(`../extension/data/${name}.json`, import.meta.url);
  await writeFile(file, `${JSON.stringify({ at, data })}\n`, 'utf8');
  console.log(`${name} · ${Object.keys(data).length} records · ${at}`);
}));
