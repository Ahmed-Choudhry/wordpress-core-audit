import assert from 'node:assert/strict';
import { test } from 'node:test';
import { findAdvisories, normalizeAdvisory } from '../extension/advisories.mjs';
import { compareVersions, parseVersion, releaseInfo } from '../extension/versions.mjs';

const coreTerm = (version = '*', bounds = {}) => ({
  criteria: `cpe:2.3:a:wordpress:wordpress:${version}:*:*:*:*:*:*:*`,
  vulnerable: true,
  ...bounds,
});
const node = (items, operator = 'OR', negate = false) => ({ operator, negate, cpeMatch: items });
const record = (nodes, operator = 'OR') => normalizeAdvisory({
  id: 'CVE-2099-1000', vulnStatus: 'Analyzed', configurations: [{ operator, nodes }],
});
const find = (entry, version) => findAdvisories([entry], version);

test('compares releases numerically and recognizes the zero-patch spelling', () => {
  assert.equal(parseVersion('6.9-beta1'), null);
  assert.equal(compareVersions('6.9.10', '6.9.4'), 1);
  assert.equal(compareVersions('6.9', '6.9.0'), 0);
  assert.deepEqual(releaseInfo({ '6.8': 'insecure', '6.8.2': 'outdated', '7.0': 'latest' }, '6.8.0'),
    { status: 'insecure', latest: '7.0', branchLatest: '6.8.2' });
});

test('matches inclusive and exclusive bounds and keeps backport branches distinct', () => {
  const affected = record([node([
    coreTerm('*', { versionStartIncluding: '6.8', versionEndExcluding: '6.8.6' }),
    coreTerm('*', { versionStartIncluding: '7.0', versionEndIncluding: '7.0.2' }),
  ])]);
  for (const version of ['6.8.0', '6.8.5', '7.0', '7.0.2']) assert.equal(find(affected, version).length, 1, version);
  for (const version of ['6.7.9', '6.8.6', '6.9', '7.0.3']) assert.equal(find(affected, version).length, 0, version);
  const exclusivelyAbove = record([node([coreTerm('*', { versionStartExcluding: '5.3.4' })])]);
  assert.equal(find(exclusivelyAbove, '5.3.4').length, 0);
});

test('handles exact releases, wildcard criteria, and negated terms', () => {
  const exact = record([node([coreTerm('5.3.4')])]);
  assert.equal(find(exact, '5.3.4')[0].conditional, false);
  assert.equal(find(exact, '5.3.5').length, 0);
  assert.equal(find(record([node([coreTerm()])]), '6.1')[0].conditional, true);
  assert.equal(find(record([node([coreTerm('6.1')], 'OR', true)]), '6.1').length, 0);
});

test('flags additional environment criteria as conditional', () => {
  const platform = { vulnerable: false, criteria: 'cpe:2.3:a:example:platform:*:*:*:*:*:*:*:*' };
  const gated = record([node([coreTerm('6.1')]), node([platform])], 'AND');
  assert.equal(find(gated, '6.1')[0].conditional, true);
  assert.equal(find(gated, '6.2').length, 0);
  const alternative = record([node([coreTerm('6.1', { vulnerable: false })]), node([coreTerm('6.1'), platform], 'AND')]);
  assert.equal(find(alternative, '6.1')[0].conditional, true);
});
