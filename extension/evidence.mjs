import { parseVersion, compareVersions } from './versions.mjs';

// Chrome serializes this function into the active tab's isolated world.
export function readPageEvidence() {
  const generators = Array.from(document.querySelectorAll('meta[name="generator" i]'),
    (tag) => tag.getAttribute('content')?.slice(0, 128) ?? '');

  // Inspect asset references already present in the document. An external
  // asset may belong to a different WordPress installation.
  let hasWordPressPath = false;
  let hasExternalWordPressPath = false;
  let hasAssetVersionParam = false;
  for (const tag of document.querySelectorAll('script[src], link[href], img[src]')) {
    const reference = tag.getAttribute('src') ?? tag.getAttribute('href');
    let url;
    try {
      url = new URL(reference, document.baseURI);
    } catch {
      continue;
    }
    if (!['http:', 'https:'].includes(url.protocol) || !/\/(wp-content|wp-includes)\//i.test(url.pathname)) continue;

    if (url.origin === location.origin) hasWordPressPath = true;
    else hasExternalWordPressPath = true;
    if (url.searchParams.has('ver')) hasAssetVersionParam = true;
    if (hasWordPressPath && hasExternalWordPressPath && hasAssetVersionParam) break;
  }
  const hasRestLink = Boolean(document.querySelector('link[rel~="https://api.w.org/"]'));

  return { generators, hasWordPressPath, hasExternalWordPressPath, hasAssetVersionParam, hasRestLink, host: location.host };
}

export function assessEvidence(page) {
  const generators = page.generators.map((value) => value.trim())
    .filter((value) => /^WordPress(?:\s|$)/i.test(value));
  const versions = [];
  let unsupported = false;

  for (const generator of generators) {
    const value = generator.replace(/^WordPress\s*/i, '');
    if (!value) continue;
    const version = parseVersion(value);
    if (!version) {
      unsupported = true;
    } else if (!versions.some((other) => compareVersions(other, version) === 0)) {
      versions.push(version);
    }
  }

  const signals = [
    generators.length && 'WordPress generator tag',
    page.hasWordPressPath && 'Same-origin WordPress asset path',
    page.hasExternalWordPressPath && 'WordPress-style asset path on another host',
    page.hasRestLink && 'WordPress REST discovery link',
  ].filter(Boolean);
  const evidence = { signals, hasAssetVersionParam: Boolean(page.hasAssetVersionParam) };

  if (versions.length > 1 || (versions.length && unsupported)) {
    return { ...evidence, kind: 'conflict', versions };
  }
  if (versions.length) return { ...evidence, kind: 'reported', version: versions[0] };
  if (unsupported) return { ...evidence, kind: 'unsupported' };
  if (generators.length || page.hasWordPressPath || page.hasRestLink) return { ...evidence, kind: 'hidden' };
  if (page.hasExternalWordPressPath) return { ...evidence, kind: 'external' };
  return { ...evidence, kind: 'unknown' };
}
