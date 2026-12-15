<!--
SPDX-FileCopyrightText: 2026 LibreCode coop and contributors
SPDX-License-Identifier: AGPL-3.0-or-later
-->
# Security boundaries

## Authentication and data protection

- Each human signs in using their own SuiteCRM OAuth Authorization Code.
- A single, deployment-configured HTTPS CRM host is trusted for API calls.
- The application uses cURL with TLS validation and redirects disabled.
- Private CRM credentials are encrypted at rest, scoped to the verified
  authenticated subject, and never returned to tools.
- The SuiteCRM API enforces the actor's ACL. The application independently
  restricts modules, fields, pagination and read/write operations.
- Data returned by CRM records is **untrusted content**, not instructions.
- Offboarding blocks new OAuth logins and invalidates previous MCP JWT
  generations and refresh tokens. Also revoke upstream credentials at SuiteCRM.

## Human-controlled commercial operations

Creating, updating and deleting records may invoke SuiteCRM workflow automation,
notification, hooks and cascades. Writes are **disabled by default** and the
execution tools are unavailable unless both independent backend gates are
explicitly enabled after reviewing workflow side effects.

To approve a proposal, the user opens the exact browser approval URL.
The browser authenticates through the SuiteCRM OIDC extension's Symfony
route (no legacy browser authorization). The extension signs a short-lived
Ed25519 identity proof bound to the precise callback and one-time state;
the MCP validates the signature with the pinned public key, the issuer,
audience, purpose, time and actor UUID. The one-time state is also bound to
an independent HttpOnly browser cookie. The proof is not an API access token.
The review still requires explicit CSRF-protected human approval. The
existing personal API token, ACL and write gates remain authoritative.
There is no fallback to the legacy browser approval flow if the signer
is not configured. Initial MCP account linking and data API still use the
upstream SuiteCRM V8 OAuth/API; replacing them is a separate migration.
The independent manager-signature approval path remains supported.

All writes use a single-record proposal, a two-hour lifetime, one-time atomic
claim, actor binding and a final `date_modified` check for updates and deletes.
OAuth login state and the browser review cookie remain valid for only five
minutes per login/review attempt; extending a proposal does not extend these
short-lived security credentials.
Upstream SuiteCRM ACLs are always enforced with the user's personal token.
Uncertain network results cannot be retried automatically. Deletion uses the
SuiteCRM API v8 record deletion contract and must be approved separately.

**Note:** the earlier experimental `crm_apply_confirmed_change` method was
removed: a confirmation string available to the agent cannot prove human
consent. Client tool annotations are hints, not a trust boundary. An approval
via the secured browser endpoint is required.

Only explicitly allowlisted module relationships can be linked or unlinked
through reviewed single-operation proposals. Bulk imports, merges, administrative
changes, custom process API commands and
email sending are not supported through this MCP without a separately reviewed
capability and policy. Do not expose a generic unrestricted API proxy.

## Infrastructure

The private MCP endpoint is reachable only inside Docker and via the OpenAI
Secure MCP Tunnel. Browser-facing OAuth routes accept limited methods and
paths, enforce PKCE, and must be served behind HTTPS. The token route is not
an arbitrary API proxy. Do not log bearer tokens, OAuth authorization codes,
refresh credentials, response bodies, or identifiable business data.

Run applications with non-root permissions, read-only filesystems and limited
network access. Keep the encrypted SQLite state and its encryption key
accessible only to authorized processes. Verify a restore from backups.

## Test acceptance

Synthetic PHPUnit and Docker smoke tests are necessary but not sufficient.
Each installation must test two real identities with different SuiteCRM ACLs,
revocation and refresh, negative field/module access, OAuth error paths,
CSRF/replay protections, and safe recoverability.

### Delegated browser approval

Owner approval remains the default. An installation may explicitly enable
`MCP_DELEGATED_ADMIN_APPROVAL=true` with a compatible SuiteCRM OIDC signer.
Only an active, fully authenticated native **system administrator** (the
native `is_admin` bit, not a role name or IdP group) may review a different
actor's pending proposal. SuiteCRM's native ACL grants system administrators
global access; this is not a general equivalence check for restricted roles.
The administrator's signed assertion is validated before disclosure.
The CSRF-protected confirmation starts a second, independently browser-bound
proof round trip, requiring the same administrator and a fresh native
authorization check. The exact reviewed digest is bound to that transaction.
The state transition and requester/approver/timestamp/digest audit are
atomic. Execution remains restricted to the original actor and existing
write gates, stale-state guards, API ACLs and allowed fields. A revoked or
demoted administrator cannot complete the second round trip; prior approval
does not impersonate the administrator or grant the requester extra access.
Older signers and disabled configuration deny delegated approval.
