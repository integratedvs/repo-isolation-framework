# Bundled Python Git transport

The source-only ZIP contains Dulwich 1.2.22 and urllib3 2.8.0 from hash-verified PyPI source distributions. No native extension, package installer or network bootstrap runs in the worker. Upstream Python copyright notices are retained in the ZIP; licenses are included alongside it (Dulwich Apache-2.0 OR GPL-2.0-or-later; urllib3 MIT).

See docs/DEPENDENCY-REVIEW.json for source URLs, distribution hashes and OSV results dated 2026-12-10. No known advisories were returned for these selected versions at query time; this is not proof that no vulnerabilities exist. The earlier 0.22.8 / 2.6.0 pair had known advisories and was replaced before first publication. The controller pins the ZIP SHA256; the release manifest independently binds all packaged bytes.
