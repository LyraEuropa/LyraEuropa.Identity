# Changelog

All notable changes to this project are documented here. The format follows Keep a Changelog and the
project uses Semantic Versioning.

## [1.0.0]

Formerly OmniEurope.Identity. The packages are renamed LyraEuropa.Identity, LyraEuropa.Identity.Blazor and
LyraEuropa.Identity.Contracts, and their version restarts at 1.0.0.

### Added

- `LyraEuropa.Identity.Contracts`: requests, responses, routes, error codes and claim types, no dependency.
- `LyraEuropa.Identity` server package: registration, sign-in with lockout, rotating refresh sessions with reuse
  detection, TOTP two-factor with recovery codes, e-mail confirmation and password reset links, administration of
  users, roles, role assignments and resource grants, optional organizations, three authorization modes, rate limiting
  and session cleanup. `AddLyraIdentity` (namespace `LyraEuropa.Identity.DependencyInjection`) and `MapLyraIdentity`
  (namespace `LyraEuropa.Identity.Routing`) register and map it.
- `LyraEuropa.Identity.Blazor` client package: in-memory access token with single-flight renewal before expiry,
  bearer handler, authentication state, navigation guard, typed account, administration and organization clients, and
  unstyled account, organization and administration pages.
- Impersonation (off by default, `Impersonation.Enabled`): an administrator views the application as another user with
  less or equal rights; a member who manages an organization can too, as a member of that organization, only when the
  host also turns `Impersonation.AllowOrganizationManagers` on (off by default). The impersonation token carries the
  actor in the RFC 8693 `act` claim; the policy is checked on the server at the start and at every renewal; every
  impersonation is written to the `impersonations` table. `RequireNoImpersonation()` marks a host route as refused
  while viewing as someone. See the README and `docs/security/impersonation-threat-model.md`.
- Demo host and WebAssembly client under `samples/`.
- Coverage and CRAP gates in the CI: every line and branch of the shipped assemblies is covered, except one justified
  gap listed in `eng/coverage-exceptions.json`, and no method scores above 30.

### Security

- Organization management needs the owner role in that organization (or an administrator); members are assigned only
  roles whose permissions the caller holds in that organization.
- Bootstrap administrators need a confirmed address.
- Adding an organization member answers the same whether or not an account uses the address.
- Impersonation is reserved to administrators by default, and a kill switch ends every running impersonation.
- Every identity answer carries `Cache-Control: no-store`.
- Dependencies: the framework packages are 10.0.16 and 11.0.1, and `Microsoft.Bcl.Cryptography` is pinned to those
  versions.
