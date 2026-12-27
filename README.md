# LOTHSCAN

**A small, transparent website quality inspector by LOTHLAND.**

Check public HTML delivery, security header signals, search metadata and basic accessibility hints from one command. No service account, API key, browser engine or third-party runtime dependency. Results are explainable: every check records a pass, review or unknown observation instead of hiding uncertainty behind a score.

## Get started

Requires Python 3.10+. From the repository root:

```sh
python3 -m lothscan --demo
python3 -m lothscan --demo --format html --output report.html
python3 -m lothscan https://example.com/ --format json
```

The offline demo uses invented HTML and simulated response timings. Open the generated HTML in your browser for a self-contained report. Scan only sites you own or are authorized to assess; replace the example URL with yours. Optional installation from a local checkout: `python3 -m pip install .` then use `lothscan`.

## What it checks

| Area | Observations |
| --- | --- |
| Security | HTTPS, HSTS, CSP, MIME sniffing, frame embedding, referrer and permissions policy |
| Delivery | HTTP status, body limit, final response header timing, elapsed time, bytes read |
| SEO | Title, meta description, canonical declaration, generic noindex directives |
| Accessibility | Document language, H1 count, alt attributes, viewport |

Output: terminal text, JSON (schema 1), or a portable HTML report. Use `--fail-on-review` in CI if your own policy requires it. Exit codes: 0 successful report, 1 request/report failure, 2 review observations when explicitly requested.

## Design and boundaries

- A single user-specified public URL; GET only, no forms, credentials, login, crawling, exploit tests, retries, JavaScript execution, cookies, or proxy configuration.
- Standard HTTP/HTTPS ports only, no URL credentials/query/fragment, public DNS answers required. Connections are pinned to a resolved public IP and HTTPS validates the hostname and certificate. At most three same-host redirects; no HTTPS downgrade.
- Reads at most 1 MiB + one detection byte per final response. Compressed, incomplete and non-HTML responses do not receive HTML checks.
- Socket timeout defaults to 10 seconds (1–30 configurable). Body reads additionally check elapsed time; OS DNS and protocol header reads can exceed a total wall-time target.
- Header presence does not certify policy quality. This is **not** a vulnerability scanner, WCAG certification, Lighthouse replacement, search ranking score, or production SLO monitor.
- No output is uploaded anywhere; reports may contain the provided public URL. Never use a URL carrying secrets. Intended for local CLI use, not a multi-tenant remote scanning service.

## Development

```sh
python3 -m unittest discover -s tests -v
```

Tests run offline, exercising request guards, redirects, HTML checks, serialization and the actual CLI. CI configuration covers Python 3.10–3.13; results are not claimed until executed.

See [Security](SECURITY.md), [Contributing](CONTRIBUTING.md), and [MIT License](LICENSE).

### Roadmap

- More tested HTML rules and configurable checks.
- Optional local browser-backed performance/accessibility integration.
- Versioned report comparison for site owners.

No production LOTHLAND service code or data is part of this project.
