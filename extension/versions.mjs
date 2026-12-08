export function parseVersion(input) {
  const value = input.trim();
  return /^(?:0|[1-9]\d{0,3})(?:\.(?:0|[1-9]\d{0,3})){1,3}$/.test(value) ? value : null;
}

export function compareVersions(left, right) {
  const a = left.split('.').map(Number);
  const b = right.split('.').map(Number);
  for (let index = 0; index < Math.max(a.length, b.length); index++) {
    const difference = (a[index] ?? 0) - (b[index] ?? 0);
    if (difference) return Math.sign(difference);
  }
  return 0;
}

export function releaseInfo(releases, version) {
  const entries = Object.entries(releases);
  const known = entries.find(([number]) => compareVersions(number, version) === 0);
  const latest = entries.filter(([, status]) => status === 'latest').map(([number]) => number)
    .sort((a, b) => compareVersions(b, a))[0];
  const branch = version.split('.').slice(0, 2).join('.');
  const branchLatest = entries.map(([number]) => number)
    .filter((number) => number.split('.').slice(0, 2).join('.') === branch)
    .sort((a, b) => compareVersions(b, a))[0];

  return { status: known?.[1] ?? 'unknown', latest, branchLatest };
}
