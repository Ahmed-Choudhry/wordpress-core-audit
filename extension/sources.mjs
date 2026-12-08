import { normalizeAdvisory } from './advisories.mjs';
import { parseVersion } from './versions.mjs';

const NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const WORDPRESS_URL = 'https://api.wordpress.org/core/stable-check/1.0/';
const FRESH_FOR = 8 * 60 * 60 * 1000;

async function readJson(url) {
  const response = await fetch(url, {
    credentials: 'omit',
    redirect: 'error',
    referrerPolicy: 'no-referrer',
    cache: 'no-store',
    signal: AbortSignal.timeout(8000),
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.json();
}

export async function fetchAdvisories() {
  const entries = new Map();
  let index = 0;
  let total;

  do {
    const url = new URL(NVD_URL);
    url.searchParams.set('virtualMatchString', 'cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*');
    url.searchParams.set('noRejected', '');
    url.searchParams.set('startIndex', String(index));
    const page = await readJson(url);

    if (page.startIndex !== index || !Number.isSafeInteger(page.totalResults) || page.totalResults < 0
      || !Array.isArray(page.vulnerabilities) || (index < page.totalResults && !page.vulnerabilities.length)) {
      throw new Error('Invalid NVD page');
    }
    total = page.totalResults;
    for (const { cve } of page.vulnerabilities) {
      const record = normalizeAdvisory(cve);
      if (record) entries.set(record.id, record);
    }
    index += page.vulnerabilities.length;
  } while (index < total);

  // The core catalog contains historical records. An empty payload should
  // fall back to a known catalog rather than yield an empty security report.
  if (!entries.size) throw new Error('No core advisory records');
  return Array.from(entries.values());
}

export function normalizeReleases(payload) {
  return Object.fromEntries(Object.entries(payload).filter(([version, status]) => parseVersion(version)
    && ['latest', 'outdated', 'insecure'].includes(status)));
}

export async function fetchReleases() {
  const releases = normalizeReleases(await readJson(WORDPRESS_URL));
  if (!Object.values(releases).includes('latest')) throw new Error('No current WordPress release');
  return releases;
}

async function fromBundle(name) {
  try {
    const bundled = await readJson(chrome.runtime.getURL(`data/${name}.json`));
    return { ...bundled, state: 'bundled' };
  } catch {
    return { state: 'unavailable' };
  }
}

async function fromSource(name, load, force) {
  const key = `catalog-v1-${name}`;
  const saved = await chrome.storage.local.get(key).then((items) => items[key]).catch(() => undefined);
  if (saved && !force && Date.now() - Date.parse(saved.at) < FRESH_FOR) return { ...saved, state: 'cached' };

  try {
    const entry = { data: await load(), at: new Date().toISOString() };
    await chrome.storage.local.set({ [key]: entry }).catch(() => {});
    return { ...entry, state: 'live' };
  } catch {
    if (saved) return { ...saved, state: 'stale' };
    return fromBundle(name);
  }
}

export function getSources(force = false) {
  return Promise.all([fromSource('advisories', fetchAdvisories, force), fromSource('releases', fetchReleases, force)]);
}

export function getDemoSources() {
  return Promise.all([fromBundle('advisories'), fromBundle('releases')]);
}
