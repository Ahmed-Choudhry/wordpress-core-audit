import { compareVersions, parseVersion } from './versions.mjs';

const CORE_CPE = 'cpe:2.3:a:wordpress:wordpress:';
const BOUNDS = [
  ['versionStartIncluding', '>='], ['versionStartExcluding', '>'],
  ['versionEndIncluding', '<='], ['versionEndExcluding', '<'],
];
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'none', 'unrated'];

function normalizeTerm(term) {
  if (typeof term.criteria !== 'string' || !term.criteria.startsWith(CORE_CPE)) return { other: true };

  // A stable numeric release cannot be compared to a beta/RC CPE. Explicit
  // non-release CPE updates are outside the stable release audit.
  const [exact, update, ...qualifiers] = term.criteria.slice(CORE_CPE.length).split(':');
  if ((exact !== '*' && !parseVersion(exact)) || !['*', '-'].includes(update)) return { excluded: true };

  return {
    exact: exact === '*' ? null : exact,
    bounds: BOUNDS.filter(([key]) => typeof term[key] === 'string')
      .map(([key, operator]) => [operator, term[key]]),
    conditional: qualifiers.some((value) => value !== '*'),
    vulnerable: term.vulnerable === true,
  };
}

function hasVulnerableTerm(node) {
  return node.terms?.some((item) => item.vulnerable) || node.nodes?.some(hasVulnerableTerm);
}

function readMetric(metrics) {
  for (const version of ['V40', 'V31', 'V30', 'V2']) {
    const entries = (metrics?.[`cvssMetric${version}`] ?? [])
      .filter(({ cvssData }) => Number.isFinite(cvssData?.baseScore) && cvssData.baseScore >= 0 && cvssData.baseScore <= 10);
    const metric = entries.find((item) => item.source === 'nvd@nist.gov' && item.type === 'Primary')
      ?? entries.find((item) => item.type === 'Primary') ?? entries[0];
    if (!metric) continue;

    const score = metric.cvssData.baseScore;
    const v2 = version === 'V2';
    const severity = score === 0 ? 'none' : score >= 9 && !v2 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : 'low';
    const standard = { V40: '4.0', V31: '3.1', V30: '3.0', V2: '2.0' }[version];
    return { score, severity, standard };
  }
  return { score: null, severity: 'unrated', standard: null };
}

export function normalizeAdvisory(cve) {
  if (!/^CVE-\d{4}-\d{4,}$/.test(cve?.id) || /^reject/i.test(cve.vulnStatus)) return null;

  const configurations = (cve.configurations ?? []).map((configuration) => ({
    and: configuration.operator === 'AND',
    negated: configuration.negate === true,
    nodes: configuration.nodes.map((node) => ({
      and: node.operator === 'AND',
      negated: node.negate === true,
      terms: node.cpeMatch.map(normalizeTerm),
    })),
  })).filter(hasVulnerableTerm);
  if (!configurations.length) return null;

  const weaknesses = (cve.weaknesses ?? []).flatMap(({ description }) => description.map(({ value }) => value))
    .filter((value) => /^CWE-\d+$/.test(value));

  return {
    id: cve.id,
    published: /^\d{4}-\d{2}-\d{2}/.test(cve.published) ? cve.published.slice(0, 10) : null,
    weaknesses: [...new Set(weaknesses)],
    ...readMetric(cve.metrics),
    configurations,
  };
}

function readTerm(term, version) {
  if (term.other) return { value: null, matches: [] };
  if (term.excluded || (term.exact && compareVersions(version, term.exact) !== 0)) {
    return { value: false, matches: [] };
  }

  let uncertain = term.conditional || (!term.exact && term.bounds.length === 0);
  for (const [operator, bound] of term.bounds) {
    if (!parseVersion(bound)) {
      uncertain = true;
      continue;
    }
    const compared = compareVersions(version, bound);
    if ((operator === '>=' && compared < 0) || (operator === '>' && compared <= 0)
      || (operator === '<=' && compared > 0) || (operator === '<' && compared >= 0)) {
      return { value: false, matches: [] };
    }
  }

  return { value: uncertain ? null : true, matches: term.vulnerable ? [term] : [] };
}

function readNode(node, children) {
  let value = null;
  if (node.and) {
    if (children.some((child) => child.value === false)) value = false;
    else if (children.length && children.every((child) => child.value === true)) value = true;
  } else if (children.some((child) => child.value === true)) {
    value = true;
  } else if (children.every((child) => child.value === false)) {
    value = false;
  }

  if (node.negated) return { value: value === null ? null : !value, matches: [] };
  if (value === false) return { value, matches: [] };

  // A true OR branch based on a non-vulnerable CPE does not prove that a
  // different, uncertain branch contains a matching vulnerable core release.
  const isConfirmed = (child) => child.confirmed ?? (child.value === true && child.matches.length > 0);
  const provenMatch = children.some(isConfirmed);
  const applicable = !node.and && provenMatch ? children.filter((child) => child.value === true) : children;
  return {
    value,
    matches: applicable.flatMap((child) => child.matches),
    confirmed: value === true && applicable.some(isConfirmed),
  };
}

function formatRange(term) {
  const exact = term.exact ? [`= ${term.exact}`] : [];
  return [...exact, ...term.bounds.map(([operator, bound]) => `${operator} ${bound}`)].join(', ') || 'No version bounds supplied';
}

export function findAdvisories(records, version) {
  const matches = [];
  for (const { configurations, ...advisory } of records) {
    const configurationsThatMatch = configurations.map((configuration) => readNode(configuration,
      configuration.nodes.map((node) => readNode(node, node.terms.map((term) => readTerm(term, version))))))
      .filter((result) => result.matches.length);
    if (!configurationsThatMatch.length) continue;

    const confirmed = configurationsThatMatch.filter((result) => result.confirmed);
    matches.push({
      ...advisory,
      conditional: confirmed.length === 0,
      ranges: [...new Set((confirmed.length ? confirmed : configurationsThatMatch)
        .flatMap((result) => result.matches.map(formatRange)))],
      url: `https://nvd.nist.gov/vuln/detail/${advisory.id}`,
    });
  }
  return matches.sort((left, right) => SEVERITIES.indexOf(left.severity) - SEVERITIES.indexOf(right.severity)
    || right.score - left.score || Number(left.conditional) - Number(right.conditional)
    || (right.published ?? '').localeCompare(left.published ?? '') || left.id.localeCompare(right.id));
}
