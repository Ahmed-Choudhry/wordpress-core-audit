import assert from 'node:assert/strict';
import { test } from 'node:test';
import { getDemoSources, getSources } from '../extension/sources.mjs';

const recently = new Date().toISOString();
const localOrigin = 'chrome-extension://example/';

function useChrome(t, saved = {}) {
  globalThis.chrome = {
    runtime: { getURL: (path) => `${localOrigin}${path}` },
    storage: { local: { get: async (key) => ({ [key]: saved[key] }), set: async () => {} } },
  };
  t.after(() => { delete globalThis.chrome; });
}

test('the demo reads only bundled data', async (t) => {
  const paths = [];
  useChrome(t);
  t.mock.method(globalThis, 'fetch', async (url) => {
    const path = String(url);
    paths.push(path);
    return Response.json({ at: recently, data: {} });
  });

  const results = await getDemoSources();
  assert.deepEqual(paths.sort(), [`${localOrigin}data/advisories.json`, `${localOrigin}data/releases.json`]);
  assert.deepEqual(results.map((item) => item.state), ['bundled', 'bundled']);
});

test('uses recent cache without requerying feeds, and labels it stale after a refresh failure', async (t) => {
  const entry = { at: recently, data: [] };
  useChrome(t, { 'catalog-v1-advisories': entry, 'catalog-v1-releases': entry });
  const network = t.mock.method(globalThis, 'fetch', async () => { throw new Error('Network unavailable'); });

  const cached = await getSources();
  assert.deepEqual(cached.map((item) => item.state), ['cached', 'cached']);
  assert.equal(network.mock.callCount(), 0);

  const stale = await getSources(true);
  assert.deepEqual(stale.map((item) => item.state), ['stale', 'stale']);
  assert.equal(network.mock.callCount(), 2);
});

test('falls back to bundled data if both feeds fail and there is no cache', async (t) => {
  useChrome(t);
  t.mock.method(globalThis, 'fetch', async (url) => String(url).startsWith(localOrigin)
    ? Response.json({ at: recently, data: {} }) : new Response(null, { status: 503 }));
  assert.deepEqual((await getSources()).map((item) => item.state), ['bundled', 'bundled']);
});
