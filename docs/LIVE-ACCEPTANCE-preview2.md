# Live acceptance addendum — 0.3.0-preview.2

Date: 2026-12-09. Result: PASS for the bounded macOS repository-command acceptance.

The unchanged archive SHA256 is `7d4ad96a3f9ece7091302b3235cd293fbf80d6f57813d48714dd511067848482`. This addendum supersedes the earlier NOT_RUN status for live repository command orchestration only; it does not alter the frozen archive or extend other acceptance claims.

Two fresh sandboxes were created under a separate gateway with dedicated TLS and sandbox-launch signing keys, separate VM state, and no host mounts. Both used already approved private test repositories without changing App selections or grants.

| Check | Result |
|---|---|
| Packaged enrollment for each repository | PASS; distinct returned sandbox identities |
| Authenticated initial checkout | PASS; each matched its observed main revision |
| Single-repository read-only scope | PASS; one repository listed, Contents read and Metadata read |
| GitHub sibling denial | 404 in both directions |
| Worker sibling API and Git-route denials | 403 in both directions |
| Worker push-route denial | 403 in both workers |
| Refresh existing checkout | PASS; fetch completed, dirty README and HEAD preserved |
| Pending lease cleanup by refresh | PASS; deliberately pending tokens subsequently returned 401 |
| Packaged stop with a live pending token | PASS; access changed from 200 to 401, no new credential issued |
| Existing state / policy drift / sandbox identity drift | Refused |
| Host-home and sibling-file access | Absent; workers ran as UID 1000 |
| Package manifest after tests | PASS; all 53 source/package files unchanged |
| Cleanup | All token ledgers empty; both new sandboxes stopped; gateway listeners absent |

No model API was called, no additional inference spending occurred, no repository write/publish/merge or permission expansion occurred, and nothing was published. The prior conservative budget ledger remains five attempts / 1000 reserved cents; this is not a claim of a new charge or final provider invoicing. Existing runtime inventories and selected prior-pilot configuration/budget bytes matched before and after.

## Bootstrap findings retained

The first fresh gateway start failed because its Unix socket path exceeded the macOS path-length limit. Moving only the new runtime to a shorter private canonical path resolved this. The initial enrollment attempts then refused because listener mTLS does not supply sandbox-launch signing. A dedicated launch-signing key was generated under the fresh runtime's TLS JWT directory before successful enrollment. No signing keys were copied from an existing environment, and no GitHub tokens were issued during those failed enrollments. The failed state directories/logs were preserved; successful attempts used new controller state.

Operators must verify both prerequisites before enrollment. The frozen package was not patched or silently relabeled during this test.

## Limits

This tests the read-only repository commands on macOS, with branch main and the pinned reviewed image/backend. It is not Windows acceptance, a new inference-client test, a general credential-security proof against a compromised host/backend, or acceptance of all remote policy/cloud/provider controls. A private sibling's existence was established through its own successful authenticated checkout; a bare 404 alone would not establish that. The configured inference endpoint was intentionally inactive and its functionality was not tested. No public release is authorized.
