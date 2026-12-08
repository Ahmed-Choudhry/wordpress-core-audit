# WordPress Core Audit

A Chrome extension for WordPress maintainers and security reviewers. It records the evidence behind a reported core version, checks that release against published NVD advisories, and exports a Markdown report for review.

<img src="docs/demo.png" alt="Offline demo showing the example release, advisory summary, and a severity-rated CVE" width="360"> <img src="docs/evidence.png" alt="WordPress asset evidence and an unavailable core version in the extension popup" width="360">

## Try the demo in Chrome

1. Download or clone this repository. If you downloaded a ZIP, extract it first.
2. Open `chrome://extensions`, enable **Developer mode**, and select **Load unpacked**. Choose the `extension/` directory.
3. Leave the extensions page open. Open **WordPress Core Audit** from the Chrome toolbar and click **Try demo**.

The demo evaluates an example WordPress 6.9.4 release against the bundled snapshot. Expand a finding to read its affected-version criteria, filter by severity or weakness, and export a sample Markdown report. **Back to tab** returns to the active page’s report. [View a sample export](docs/sample-report.md)

## Read the evidence

| Popup status | Evidence |
| --- | --- |
| **Page-reported** | A WordPress generator tag supplies a stable numeric release. Public metadata can be cached or altered. |
| **Admin-entered** | The reviewer supplied the release from [Site Health](https://wordpress.org/documentation/article/site-health-screen/#wordpress) or [`wp core version`](https://developer.wordpress.org/cli/commands/core/version/). |
| **WordPress indicators** | The page includes a same-origin WordPress asset path, a REST discovery link, or a WordPress generator tag without a version. |
| **Possible WordPress** | The only clue is a WordPress-style asset path hosted elsewhere. |
| **Conflict** | The generator values disagree. Use a release confirmed by an administrator. |

An asset’s `?ver=` value can identify a plugin, theme, library, or cache key. Only a stable generator value or administrator input starts advisory matching. This prevents an asset version from producing a misleading site report. [WordPress asset version documentation](https://developer.wordpress.org/reference/functions/wp_enqueue_script/#parameters)

## How it works

```text
Active tab markup ──→ Version evidence ──→ Assessed release
                                                  │
Bundled snapshot or live catalogs ──→ Local version-range matching
                                                  │
                                     Popup findings and Markdown export
```

- **Evidence** reads the active tab’s top-level DOM after the toolbar action. Retaining only the hostname, version evidence, and signal types keeps page contents out of the report.
- **Matching** evaluates the structured NVD criteria for the WordPress core CPE. It handles inclusive and exclusive bounds, separate release branches, and additional configuration requirements. Open a **Conditional** match to review its requirements. A matching version alone cannot establish exploitability.
- **Freshness** shows the state and timestamp for each source. A recent local cache is used for up to eight hours. Refresh tries the live feeds immediately. If they fail, the extension falls back to the last saved copy or the bundled snapshot.
- **Export** includes the assessed release, evidence, source timestamps, and every advisory match. The popup filters affect only the view.

## Privacy and coverage

The toolbar action grants temporary `activeTab` access. `scripting` reads the active page and `storage` caches the public catalogs. The extension sends catalog requests only to NVD and WordPress.org. Those requests carry no inspected hostname, page contents, or assessed release. The demo reads only local files.

The report covers WordPress core CVEs returned by the NVD product query with usable matching criteria. Disclosures can appear before the catalog is updated. Themes, plugins, and custom patches require their own review. An empty list means the catalog returned no match for the assessed version.

## Develop and test

Load `extension/` unpacked and click **Reload** on the extension card after making changes. The extension uses Chrome APIs and plain JavaScript, HTML, and CSS. Run the automated tests with Node.js 24:

```sh
node --test
```

GitHub Actions runs the same command on pushes and pull requests. Tests cover exact version handling, conflicting evidence, CDN asset clues, backport gaps, conditional matches, and offline data sources.

To refresh both bundled data files from their public sources, run `node scripts/refresh-snapshots.mjs` from the repository root. Verify the demo after refreshing the snapshots.

## Sources

- [NVD Vulnerability APIs](https://nvd.nist.gov/developers/vulnerabilities)
- [MITRE Common Weakness Enumeration](https://cwe.mitre.org/)
- [WordPress.org release status API](https://codex.wordpress.org/WordPress.org_API)
- [WordPress security releases](https://wordpress.org/news/category/security/)

This product uses the NVD API but is not endorsed or certified by the NVD.
