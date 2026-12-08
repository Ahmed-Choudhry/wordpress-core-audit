import assert from 'node:assert/strict';
import { test } from 'node:test';
import { assessEvidence, readPageEvidence } from '../extension/evidence.mjs';

test('uses a stable generator value and treats a .0 spelling as equivalent', () => {
  const result = assessEvidence({ generators: ['WordPress 6.9', 'WordPress 6.9.0'] });
  assert.equal(result.kind, 'reported');
  assert.equal(result.version, '6.9');
});

test('holds back conflicts and unsupported generator values', () => {
  assert.equal(assessEvidence({ generators: ['WordPress 6.9', 'WordPress 6.9.1'] }).kind, 'conflict');
  assert.equal(assessEvidence({ generators: ['WordPress 7.0-RC1'] }).kind, 'unsupported');
  assert.equal(assessEvidence({ generators: ['WordPress 6.9', 'WordPress 7.0-RC1'] }).kind, 'conflict');
});

test('reads a versioned asset reference without treating its value as core evidence', (t) => {
  const base = 'https://test.example.invalid';
  let asset = '/wp-content/themes/example/site.css?ver=1.8.0';
  const document = {
    baseURI: base,
    querySelectorAll(selector) {
      return selector.startsWith('meta') ? [] : [{ getAttribute: (name) => name === 'href' ? asset : null }];
    },
    querySelector() { return null; },
  };
  const location = { origin: base, host: 'test.example.invalid' };
  Object.assign(globalThis, { document, location });
  t.after(() => { delete globalThis.document; delete globalThis.location; });

  const sameHost = assessEvidence(readPageEvidence());
  assert.equal(sameHost.kind, 'hidden');
  assert.equal(sameHost.hasAssetVersionParam, true);
  assert.equal(sameHost.version, undefined);

  asset = `https://cdn.example.invalid${asset}`;
  const otherHost = assessEvidence(readPageEvidence());
  assert.equal(otherHost.kind, 'external');
  assert.equal(otherHost.version, undefined);

  asset = '/assets/site.css?ver=1.8.0';
  const generic = assessEvidence(readPageEvidence());
  assert.equal(generic.kind, 'unknown');
  assert.equal(generic.hasAssetVersionParam, false);
});
