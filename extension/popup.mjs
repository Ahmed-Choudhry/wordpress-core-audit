import { readPageEvidence, assessEvidence } from './evidence.mjs';
import { findAdvisories } from './advisories.mjs';
import { getDemoSources, getSources } from './sources.mjs';
import { parseVersion, releaseInfo } from './versions.mjs';

const byId = (id) => document.getElementById(id);
const DEMO = { kind: 'demo', version: '6.9.4' };
const STATE_TEXT = {
  reported: ['Page-reported', 'Reported by the page’s generator tag. Confirm the installed release in WordPress before acting.'],
  manual: ['Admin-entered', 'Using the release you supplied from your administration tools.'],
  demo: ['Demo', 'Example audit using bundled advisory records.'],
  conflict: ['Conflict', 'Generator tags disagree. Enter the version reported by your administration tools.'],
  unsupported: ['Unrecognized version', 'The generator reports a value outside the stable numeric release format.'],
  hidden: ['WordPress indicators', 'WordPress indicators are visible, but the page gives no core version.'],
  external: ['Possible WordPress', 'An asset on another host suggests WordPress. The page’s core version is unknown.'],
  unknown: ['No evidence', 'No WordPress indicators were found in the visible page metadata.'],
  inaccessible: ['Unavailable', 'Chrome does not allow inspection of this tab or the page is inaccessible.'],
};
const SOURCE_TEXT = { live: 'live', cached: 'recent cache', stale: 'older cache', bundled: 'offline snapshot' };
const WEAKNESSES = {
  'CWE-20': 'Improper input validation',
  'CWE-22': 'Path traversal',
  'CWE-79': 'Cross-site scripting',
  'CWE-89': 'SQL injection',
  'CWE-98': 'Improper PHP file inclusion',
  'CWE-200': 'Information exposure',
  'CWE-269': 'Improper privilege management',
  'CWE-284': 'Improper access control',
  'CWE-287': 'Improper authentication',
  'CWE-352': 'Cross-site request forgery',
  'CWE-367': 'Time-of-check to time-of-use race condition',
  'CWE-400': 'Uncontrolled resource consumption',
  'CWE-434': 'Unrestricted file upload',
  'CWE-436': 'Interpretation conflict',
  'CWE-502': 'Unsafe deserialization',
  'CWE-601': 'Open redirect',
  'CWE-639': 'Authorization bypass through a user-controlled key',
  'CWE-862': 'Missing authorization',
  'CWE-863': 'Incorrect authorization',
  'CWE-918': 'Server-side request forgery',
};

let host = '';
let evidence = { kind: 'inaccessible', signals: [] };
let selection;
let tabSelection;
let report;
let request = 0;
let sourceLoad;

function makeNode(name, text, className) {
  const node = document.createElement(name);
  if (text) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function externalLink(text, url) {
  const link = makeNode('a', text);
  link.href = url;
  link.target = '_blank';
  link.rel = 'noreferrer';
  return link;
}

function showVersion() {
  const kind = selection?.kind ?? evidence.kind;
  const demo = kind === 'demo';
  const [label, description] = STATE_TEXT[kind];
  const version = selection?.version;
  byId('version').textContent = version ?? (kind === 'conflict' ? 'Conflicting versions' : 'Version unavailable');
  byId('version').classList.toggle('numeric', Boolean(version));
  byId('provenance').textContent = label;
  byId('provenance').dataset.kind = kind;
  byId('version-note').textContent = description;
  byId('site').textContent = demo ? 'Offline demo' : host || 'Current tab';
  byId('site').title = demo ? '' : host;
  byId('demo').textContent = demo ? 'Back to tab' : 'Try demo';
  byId('manual').hidden = demo;
  const signals = demo ? [] : [...evidence.signals];
  if (!demo && evidence.versions?.length) signals.push(`Reported releases: ${evidence.versions.join(', ')}`);
  byId('signals').textContent = signals.join(' · ');
  byId('signals').hidden = signals.length === 0;
  byId('asset-note').hidden = !evidence.hasAssetVersionParam || Boolean(version);
}

function weaknessLabels(finding) {
  return finding.weaknesses.map((id) => WEAKNESSES[id] ? `${WEAKNESSES[id]} (${id})` : id);
}

function scoreLabel(finding) {
  const label = finding.severity.charAt(0).toUpperCase() + finding.severity.slice(1);
  return finding.score === null ? label : `${label} ${finding.score.toFixed(1)}`;
}

function appendDetail(container, label, text) {
  const line = makeNode('p');
  line.append(makeNode('strong', `${label} `), text);
  container.append(line);
}

function findingRow(finding) {
  const row = makeNode('li', '', 'finding');
  const details = makeNode('details');
  const summary = makeNode('summary');
  const heading = makeNode('span', '', 'finding-heading');
  const severity = makeNode('span', scoreLabel(finding), 'severity');
  severity.dataset.severity = finding.severity;
  const label = makeNode('span', '', 'finding-label');
  label.append(makeNode('span', `${finding.id}${finding.conditional ? ' · Conditional' : ''}`, 'finding-id'));
  const primaryWeakness = WEAKNESSES[finding.weaknesses[0]] ?? finding.weaknesses[0];
  if (primaryWeakness) label.append(makeNode('span', primaryWeakness, 'finding-weakness'));
  heading.append(label, severity);
  summary.append(heading);

  const body = makeNode('div', '', 'finding-body');
  const weaknesses = weaknessLabels(finding);
  if (weaknesses.length) appendDetail(body, 'Weakness', weaknesses.join(', '));
  appendDetail(body, 'Affected criteria', finding.ranges.join(' or '));
  if (finding.standard) appendDetail(body, 'Scoring', `CVSS ${finding.standard} base score`);
  if (finding.published) appendDetail(body, 'Published', finding.published);
  if (finding.conditional) body.append(makeNode('p', 'The source has missing version bounds or additional requirements. Review the full advisory.'));
  body.append(externalLink('Read NVD advisory', finding.url));
  details.append(summary, body);
  row.append(details);
  return row;
}

function showFindings() {
  const search = byId('search').value.trim().toLowerCase();
  const severity = byId('severity').value;
  const visible = report.findings.filter((finding) => (severity === 'all' || finding.severity === severity)
    && [finding.id, ...weaknessLabels(finding)].some((word) => word.toLowerCase().includes(search)));
  byId('findings').replaceChildren(...visible.map(findingRow));
  byId('findings').hidden = visible.length === 0;
  byId('filter-status').hidden = visible.length === report.findings.length;
  byId('filter-status').textContent = `Showing ${visible.length} of ${report.findings.length} matches.`;
}

function sourceLabel(name, source, format = (date) => date.toLocaleString()) {
  return source.at ? `${name} · ${SOURCE_TEXT[source.state]} · ${format(new Date(source.at))}` : `${name} · unavailable`;
}

function releaseMessage(info, version) {
  if (!info) return 'The WordPress release status is unavailable.';
  const { status, latest, branchLatest } = info;
  if (status === 'latest') return `WordPress.org lists ${version} as the current release.`;
  if (status === 'unknown') return `WordPress.org did not list this version in the release data. Check the official release archive.`;

  const message = status === 'insecure'
    ? `WordPress.org marks ${version} as insecure. Review an update to ${latest}.`
    : `WordPress.org lists ${version} as an older release. The current release is ${latest}.`;
  return branchLatest && branchLatest !== version && branchLatest !== latest
    ? `${message} Latest listed release in this branch: ${branchLatest}.`
    : message;
}

function showReport() {
  const { findings, advisories, releases, info, version, kind } = report;
  const demo = kind === 'demo';
  const status = byId('report-status');
  if (!advisories.data) status.textContent = demo ? 'The bundled sample data is unavailable.' : 'Advisory data is unavailable. Refresh to try again.';
  else if (findings.length) status.textContent = `NVD criteria matching WordPress ${version}.`;
  else status.textContent = `No matching NVD criteria for WordPress ${version} in this catalog.`;
  if (!demo && ['bundled', 'stale'].includes(advisories.state)) {
    status.append(` Using ${SOURCE_TEXT[advisories.state]} data.`);
  }

  byId('total-count').textContent = findings.length;
  byId('priority-count').textContent = findings.filter(({ severity }) => ['high', 'critical'].includes(severity)).length;
  byId('conditional-count').textContent = findings.filter(({ conditional }) => conditional).length;
  byId('totals').hidden = !advisories.data;
  byId('filters').hidden = findings.length === 0;
  byId('sources').hidden = false;
  byId('refresh').hidden = demo;
  byId('export').hidden = !advisories.data;
  byId('nvd-source').textContent = sourceLabel('NVD', advisories);
  byId('wp-source').textContent = sourceLabel('WordPress.org', releases);
  const release = byId('release');
  release.replaceChildren(makeNode('p', releaseMessage(info, version)),
    externalLink('Review WordPress releases', 'https://wordpress.org/download/releases/'));
  if (releases.state === 'stale' || (!demo && releases.state === 'bundled')) {
    release.append(makeNode('p', `Release status uses ${SOURCE_TEXT[releases.state]} data.`));
  }
  release.hidden = false;
  showFindings();
}

async function runReport(force = false) {
  const current = ++request;
  const { version, kind } = selection;
  report = undefined;
  byId('report').hidden = false;
  byId('report').setAttribute('aria-busy', 'true');
  byId('report-status').textContent = `Checking public advisory data for WordPress ${version}…`;
  for (const id of ['totals', 'release', 'filters', 'filter-status', 'findings', 'sources', 'refresh', 'export']) byId(id).hidden = true;
  byId('search').value = '';
  byId('severity').value = 'all';
  if (kind !== 'demo') sourceLoad ??= getSources(force).finally(() => { sourceLoad = undefined; });
  const [advisories, releases] = await (kind === 'demo' ? getDemoSources() : sourceLoad);
  if (current !== request) return;

  const findings = advisories.data ? findAdvisories(advisories.data, version) : [];
  const info = releases.data ? releaseInfo(releases.data, version) : null;
  report = { version, kind, advisories, releases, findings, info };
  showReport();
  byId('report').setAttribute('aria-busy', 'false');
}

async function inspectCurrentTab() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const url = new URL(tab.url);
    if (!['http:', 'https:'].includes(url.protocol)) return;
    host = url.host;
    const [result] = await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: readPageEvidence });
    host = result.result.host;
    evidence = assessEvidence(result.result);
  } catch {
    // The selected tab may disappear, navigate, or be restricted by Chrome.
  } finally {
    if (!tabSelection && evidence.kind === 'reported') {
      tabSelection = { kind: evidence.kind, version: evidence.version };
      if (!selection) {
        selection = tabSelection;
        void runReport();
      }
    }
    showVersion();
  }
}

function exportReport() {
  const { version, kind, findings, advisories, releases, info } = report;
  const demo = kind === 'demo';
  const utc = (date) => date.toISOString();
  const safe = (value) => value.replace(/[\\`*_[\]<>|]/g, '\\$&').replace(/[\r\n]/g, ' ');
  const lines = [
    '# WordPress Core Audit', '',
    demo ? '- Context: Offline sample audit' : `- Site: ${safe(host || 'Current tab unavailable')}`,
    `- Core version assessed: ${version} (${STATE_TEXT[kind][0].toLowerCase()})`,
    `- Evidence: ${demo ? 'Bundled advisory and release data for an example version' : evidence.signals.join(', ') || 'No accessible page signals'}`,
    `- Generated: ${new Date().toISOString()}`,
    `- ${sourceLabel('NVD', advisories, utc)}`,
    `- ${sourceLabel('WordPress.org', releases, utc)}`,
    '', '## Summary', '',
    `${findings.length} published NVD matches (${findings.filter((item) => item.conditional).length} conditional).`,
    '', releaseMessage(info, version), '', '## Advisory matches', '',
  ];

  if (!findings.length) lines.push('No matching NVD criteria in this catalog.', '');
  for (const finding of findings) {
    const weaknesses = weaknessLabels(finding);
    lines.push(`### [${finding.id}](${finding.url})`, '',
      `- Severity: ${scoreLabel(finding)}${finding.standard ? ` (CVSS ${finding.standard})` : ''}`,
      `- Applicability: ${finding.conditional ? 'Conditional. Review the full advisory.' : 'Published criteria match the assessed version.'}`,
      `- Affected criteria: ${safe(finding.ranges.join(' or '))}`);
    if (finding.published) lines.push(`- Published: ${finding.published}`);
    if (weaknesses.length) lines.push(`- Weakness: ${weaknesses.join(', ')}`);
    lines.push('');
  }

  lines.push('## Scope', '',
    'This report covers WordPress core releases with structured criteria in the NVD catalog. Catalog coverage can lag disclosures. Conditional findings have missing version bounds or may depend on hosting, additional components, or configuration. Confirm findings against the official security releases.',
    '', '[WordPress security releases](https://wordpress.org/news/category/security/)', '',
    'This product uses the NVD API but is not endorsed or certified by the NVD.', '');
  const blobUrl = URL.createObjectURL(new Blob([lines.join('\n')], { type: 'text/markdown;charset=utf-8' }));
  const link = makeNode('a');
  link.href = blobUrl;
  link.download = `wordpress-core-audit-${demo ? 'demo-' : ''}${version}.md`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(blobUrl), 1500);
}

byId('version-form').addEventListener('submit', (event) => {
  event.preventDefault();
  const input = byId('manual-version');
  const version = parseVersion(input.value);
  const error = byId('version-error');
  error.hidden = Boolean(version);
  input.setAttribute('aria-invalid', String(!version));
  if (!version) {
    error.textContent = 'Enter a stable WordPress release such as 6.9 or 6.9.4.';
    input.focus();
    return;
  }
  tabSelection = { kind: 'manual', version };
  selection = tabSelection;
  byId('manual').open = false;
  showVersion();
  void runReport();
});
byId('search').addEventListener('input', showFindings);
byId('severity').addEventListener('change', showFindings);
byId('refresh').addEventListener('click', () => void runReport(true));
byId('export').addEventListener('click', exportReport);
byId('demo').addEventListener('click', () => {
  selection = selection?.kind === 'demo' ? tabSelection : DEMO;
  showVersion();
  if (selection) {
    void runReport();
  } else {
    request++;
    report = undefined;
    byId('report').hidden = true;
  }
});
void inspectCurrentTab();
