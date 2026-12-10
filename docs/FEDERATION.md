# Host-side federation (preview)

Authentication is separate from inference protocol/model selection. Existing explicit API-key configuration remains supported. The first federation adapter is `anthropic-wif`; other providers need their own reviewed adapter. No universal OIDC exchange compatibility is claimed.

Replace a provider's `key_file` and `auth_header` with this `auth` object. Mixing modes is rejected. This configuration is a template, not an enrolled identity:

```json
{
  "type": "anthropic-wif",
  "identity_token_file": "/private/host-only/identity.jwt",
  "issuer": "https://YOUR-TRUSTED-ISSUER",
  "subject": "EXACT-PILOT-GATEWAY-SUBJECT",
  "audience": "EXACT-REGISTERED-AUDIENCE",
  "organization_id": "00000000-0000-0000-0000-000000000001",
  "workspace_id": "wrkspc_REPLACE",
  "service_account_id": "svac_REPLACE",
  "federation_rule_id": "fdrl_REPLACE"
}
```

Use protocol `messages` and origin `https://api.anthropic.com`. Models remain an explicit independent allowlist. Register a dedicated service account/rule scoped to the exact workspace with `workspace:inference`, exact issuer/subject/audience and 600-second token lifetime. Do not use organization administration or workspace developer scope. Verify server rule metadata before activation; sending IDs does not itself prove server configuration. Service accounts also have default-workspace membership; the rule must restrict exchange to the selected workspace.

Supply the identity JWT through an owned mode-0600 host file with no symlink path. Never mount it into the agent. A trusted external identity producer must rotate it; this adapter does not invoke shell commands, cloud helpers, metadata endpoints or ambient credential discovery. Kubernetes symlink-projected secrets require a separate reviewed host-side delivery step; they are not accepted directly. Accepted JWT algorithms are RS256/ES256, exact scalar audience, and remaining lifetime over 30 seconds and at most one hour.

The adapter performs claim preflight, not local signature verification. Anthropic's pinned TLS exchange endpoint must verify the signature. Access tokens are cached only in host process memory, expire within 600 seconds and no later than the source JWT, and refresh before expiry. Failed exchange/refresh refuses inference without falling back to API keys or stale tokens. No automatic exchange retry. Fresh issuer JWTs may be required by replay protection; do not disable replay protection to accommodate a stale file.

No caller-supplied exchange endpoints, headers, IDs or workspace overrides are accepted. Existing session hashes bind the complete authentication configuration. Changing identity configuration invalidates existing gateway sessions. Tokens remain bearer credentials: possession of another session token enables that session's authority. Worker isolation must prevent token theft; repository labels alone are not proof of isolation.

## Acceptance

Run `python3 -m unittest discover -s tests -p test_provider_auth.py -v` and the affected gateway tests. Simulated exchanges prove adapter behavior only, not provider trust, signature validation, billing or live client compatibility.

Before live activation: establish the exact identity producer and approved acquisition route; inspect the provider trust rule; test valid exchange and wrong-subject/audience/workspace denials; then run bounded inference through the spending-controlled pilot gateway. Preserve its existing ledger and stop control. The portable gateway's request-count budget is not a dollar cap. The paid-pilot wrapper is still separate and has not been switched to federation. No direct paid test is permitted outside the pilot's persistent budget path.

Current pilot inspection found no configured Anthropic federation profile or ambient OIDC source. GitHub Actions is suitable for a dedicated CI workload, not an ambient local Mac identity. Google Cloud is a candidate only with a dedicated pilot service account and explicitly established acquisition route; existing human/deployer credentials must not be silently repurposed.

Reference: https://platform.claude.com/docs/en/manage-claude/wif-reference
