```text
██╗██████╗ ███████╗███╗   ██╗████████╗██╗████████╗██╗   ██╗
██║██╔══██╗██╔════╝████╗  ██║╚══██╔══╝██║╚══██╔══╝╚██╗ ██╔╝
██║██║  ██║█████╗  ██╔██╗ ██║   ██║   ██║   ██║    ╚████╔╝
██║██║  ██║██╔══╝  ██║╚██╗██║   ██║   ██║   ██║     ╚██╔╝
██║██████╔╝███████╗██║ ╚████║   ██║   ██║   ██║      ██║
╚═╝╚═════╝ ╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝   ╚═╝      ╚═╝
      Accounts  ·  Sessions  ·  Two-factor  ·  Roles
```

# LyraEuropa.Identity

Accounts, sign-in, sessions, two-factor sign-in, optional organizations, roles and resource permissions for
ASP.NET Core and Blazor WebAssembly, in three packages that share one version.

| Package | Content | Used by |
| --- | --- | --- |
| `LyraEuropa.Identity` | Server: accounts, password hashing, access tokens, rotated session cookie, authenticator codes, organizations, roles and resource permissions, EF Core storage, minimal API endpoints | the ASP.NET Core back end |
| `LyraEuropa.Identity.Blazor` | Client: typed API clients, authentication state, single-flight token renewal, navigation guard, unstyled account and administration pages | the Blazor WebAssembly front end |
| `LyraEuropa.Identity.Contracts` | Requests, responses, routes, error codes and claim types, no dependency | both |

The front end never references the server package, so no database or hashing code reaches the browser.

```powershell
dotnet add package LyraEuropa.Identity          # ASP.NET Core back end (brings LyraEuropa.Identity.Contracts)
dotnet add package LyraEuropa.Identity.Blazor   # Blazor WebAssembly front end (brings LyraEuropa.Identity.Contracts)
```

The packages target `net10.0` and `net11.0`.

## Status

Version 1.0.0 is the first release. See
[CHANGELOG.md](CHANGELOG.md).

## Security model

- **Passwords** are hashed with PBKDF2 (the ASP.NET Core password hasher) behind a replaceable hasher, so an
  application can verify legacy hashes and rehash them at the next sign-in. Minimum and maximum lengths are
  enforced on the server.
- **Access token**: a short-lived JWT (15 minutes by default), returned in the response body and kept in memory by
  the client only, never in `localStorage` or `sessionStorage`.
- **Session cookie**: an opaque random token, stored on the server as a SHA-256 hash only, sent in a cookie that is
  `HttpOnly`, `Secure`, `SameSite=Strict` and limited to the session routes. It is rotated on every renewal; an
  already rotated token presented again after a short grace revokes the whole session.
- **Session routes** also require a custom request header, so a cross-site form cannot call them.
- **Revocation** takes effect immediately: every authenticated request checks that its session is still open and its
  account still enabled.
- **Lockout** after repeated failed sign-ins, and built-in rate limiting (per address, per /64 network for IPv6) on
  the sign-in, two-factor, registration and reset routes. An unknown address goes through the same password hashing
  as a known one. Failures are counted and the lock decided by conditional updates on the account row, so parallel
  attempts get no more tries than the limit, and a lock written by a parallel attempt refuses the right password too.
- **Links sent by e-mail** (password reset, address confirmation) carry single-use random tokens stored hashed, with
  an expiry. Asking for a link never reveals whether an account exists, and neither does registering while e-mail
  confirmation is required (see Registration).
- **Two-factor sign-in** with an authenticator application (TOTP, RFC 6238), optional per user, with single-use
  recovery codes stored as keyed hashes. A code is refused when it was already used in its time step.
- **Organizations**: the organization a request works in is sent in a header and checked against the user's
  memberships; roles, grants and resources of one organization never count in another.

Passwords, tokens, recovery codes and authenticator secrets are never logged.

## Server (`LyraEuropa.Identity`)

### Registration

```csharp
using LyraEuropa.Identity;
using LyraEuropa.Identity.DependencyInjection; // AddLyraIdentity
using LyraEuropa.Identity.Routing; // MapLyraIdentity

// The application's own context: call modelBuilder.ApplyLyraIdentityModel() in OnModelCreating.
builder.Services.AddDbContext<AppDbContext>(db => db.UseNpgsql(connectionString));
builder.Services.AddSingleton<IIdentityEmailSender, AppEmailSender>(); // confirmation is then required, see Bootstrap administrators
builder.Services.AddLyraIdentity<AppDbContext>(options =>
{
    options.Jwt.SigningKey = builder.Configuration["Identity:SigningKey"]; // at least 32 bytes, kept out of source control
    options.AuthorizationMode = IdentityAuthorizationMode.Roles;
    options.Organizations.Enabled = true;
    options.Permissions.Declare("project.read", "project.write");
    options.BootstrapAdministrators.Add("owner@example.com");
});

// Or the ready-made context holding only the identity tables:
builder.Services.AddLyraIdentity(db => db.UseSqlite(connectionString), options => { /* same options */ });

var app = builder.Build();
app.MapLyraIdentity(); // every route of IdentityRoutes below /api/identity
app.MapGet("/projects", ListProjects).RequireIdentityPermission("project.read");
```

The host refuses to start when the signing key is missing or shorter than 32 bytes, when e-mail confirmation is
`Required` without an `IIdentityEmailSender`, when a sender is registered without `Email.PublicBaseUrl`, or when
`BootstrapAdministrators` is set while registration is open and e-mail confirmation is not required.

`POST register` answers depend on e-mail confirmation:

- **Confirmation required** (`Email.ConfirmationMode` `Required`, or `Automatic` with a sender): `202 Accepted` with no
  body, the same for a new address and for an address that already has an account. A new address gets its account and
  the confirmation link. A known address changes nothing: the owner of an enabled account receives a password reset
  link instead (which also confirms the address, so the owner of the mailbox takes back an account someone else opened
  with it), and a disabled account receives nothing. The `Register` page then only says to check the mailbox.
- **Confirmation not required**: `201 Created` with the profile, or `409 email_taken` for a known address.

### Bootstrap administrators

An address listed in `BootstrapAdministrators` becomes administrator once its account exists and the address is
confirmed (confirmation link or password reset link), checked at confirmation, password reset, sign-in and startup.
The confirmation link needs the password of the account too (`ConfirmEmailRequest.Password`, checked under the
lockout; a wrong one answers 400 `invalid_credentials` and leaves the link usable): someone who registered another
person's address with their own password cannot have it confirmed, or promoted, by the owner of the mailbox clicking
the link. That owner takes the account over with a password reset instead.
Each account is promoted at most once (`LyraUser.BootstrapAppliedAt`): an administrator flag removed later stays
removed. Because whoever registers an address first owns the account, the list needs either required confirmation
(an `IIdentityEmailSender` with `Email.ConfirmationMode` `Automatic` or `Required`) or `RegistrationOpen = false`;
with registration closed, an account the application creates itself must have `EmailConfirmed` set to be promoted.

### Database

The mapping uses no provider-specific feature and the package ships no migration: the application adds a migration
for the identity tables (prefixed `identity_` by default) or calls `EnsureCreated`. The schema must exist before the
host starts, because startup creates the organization owner role and applies the bootstrap administrators.

### Sessions

- Sign-in answers a short access token (JWT, HMAC SHA-256, 15 minutes by default) in the body.
- The refresh token (32 random bytes, stored only as a SHA-256 hash) travels in an HttpOnly, Secure, SameSite=Strict
  cookie whose path is `{prefix}/session`. Each refresh rotates it. A rotated token presented again within
  `Sessions.ReuseGrace` (20 seconds by default, zero to two minutes, zero turns it off) while its successor is still
  unused gets a new access token for the same session. After a lost response it also gets a new refresh token in the
  cookie, which replaces the unused successor (presenting that successor later revokes the session); a request that ran
  at the same moment as the exchange only gets the access token and leaves the cookie to the winner. Two tabs
  refreshing together, or a response lost on the network, do not sign the user out, and the session never holds more
  than one live refresh token. Any other second use (later, or after the successor was used) revokes the whole
  session. Sessions have an idle timeout (14 days) and an absolute
  lifetime (30 days).
- `session/refresh` and `session/logout` require the `X-Identity-Session` header, which forces a CORS preflight.
- `session/refresh` without a session cookie (an anonymous visitor) answers 204 with no body and sets no cookie. A
  cookie the server does not accept still answers 401 `session_expired` and clears the cookie.
- Every answer below the prefix carries `Cache-Control: no-store`, refusals included, so no token or profile is kept
  by a cache.
- Every authenticated request checks that the session is still open and the user enabled, so logout, password reset
  and disabling take effect at once (one database query per request).

### E-mail

Register an `IIdentityEmailSender` to enable e-mail confirmation and password reset. Links are built from
`Email.PublicBaseUrl` and the page paths, never from the request host. Forgot password and resend confirmation always
answer 202.

### Authorization

| Mode | Meaning |
| --- | --- |
| `None` | Every signed-in, enabled user holds every permission (administration still needs an administrator). |
| `Roles` | Union of the permissions of the user's roles: application-wide, or held in the current organization. |
| `ResourcePermissions` | Roles, plus grants of one permission on one resource. |

Administrators hold every permission. With organizations enabled, requests name their organization with the
`X-Organization-Id` header: a non-member gets 403 before any endpoint runs, and `ICurrentOrganization.Id` tells the
application which data to show. Inside an organization only the roles and resource grants held in that organization
count; without the header, only the application-wide ones. For one resource, call
`IAuthorizationService.AuthorizeAsync(user, new IdentityResource("project", id, project.OrganizationId), new
IdentityPermissionRequirement("project.read"))` or `IIdentityAuthorization`. Pass the organization the resource
belongs to: a resource of another organization than the request's is then always refused, so a member cannot open
another organization's resource by its identifier.

Resource grants are made, listed and revoked in the organization named by the header of the administration request
(application-wide without it). A grant in an organization needs the user to be a member, counts only in that
organization, and is deleted when the user is removed from it.

### Organizations

The creator of an organization holds the owner role there. Managing members (adding one, replacing its roles,
removing one) needs an administrator, or in that organization:

- in `None` mode, the owner role (every member holds every permission in that mode, so the permission alone would let
  any member manage); in the other modes, the `identity.organization.manage` permission through the roles held there;
- assigning only roles whose permissions are all among the permissions of the roles the caller holds there. An owner
  holds exactly the permissions of the owner role: an administrator adds to that role what owners may hand out;
- holding the owner role to assign the owner role, or to remove an owner or change its roles.

`GET organizations` and the profile's organizations set `Manages` on each membership the user may manage that way, so
a client can tell where to offer member management and "View as"; the server checks every request again.

`POST organizations/{organizationId}/members` answers 204 with no body whether or not an account uses the address:
an address no account uses changes nothing, and so does, when e-mail confirmation is required, an account whose
address is not confirmed (an address nobody proved cannot join an organization). The refusals that do not depend on
the account come first and are the same for every address: 404 `not_found` for an unknown organization or role, 403
`forbidden` for a caller who may not manage or may not hand out those roles, 400 `validation_failed` for a missing or
malformed address. Only a member's own facts refuse afterwards (403 for an owner's roles, 409 `last_owner`), and the
member listing shows them already. Without required confirmation an owner adds any account, so the address it was
registered with proves nothing.

The account is added without being asked, and the member listing then shows its name and address to every member:
whoever may create an organization (any user by default, `Organizations.AnyUserCanCreate`) can therefore still learn
whether an address has an account, and that account's display name, by adding it and reading the listing. The package
has no invitation an account accepts first; a host for which that matters sets `AnyUserCanCreate` to false and creates
the organizations itself. See [docs/security/organization-members.md](docs/security/organization-members.md).

The member changes of one organization run one after the other: each runs in a transaction that first writes the
organization row, so two owners removing or demoting each other at the same moment cannot both succeed. Under an
execution strategy that retries (for example `EnableRetryOnFailure`), a retry after a transient error runs the change
again with the same context.

No change may leave an organization without an owner (409 `last_owner`), administrators included, whether it goes
through the member routes or through `admin/role-assignments`.

### Passwords

Passwords are hashed with the ASP.NET Core PBKDF2 hasher behind `IIdentityPasswordHasher`. To move from another
scheme, register an implementation that checks the old hashes and answers `SuccessRehashNeeded`: the password is
hashed again with the default format at the next sign-in.

### Two-factor

- Turning the authenticator on needs the current password (a wrong one counts toward the lockout) and a first code;
  turning it off needs the password.
- Ten recovery codes of 16 characters (80 bits, four groups of four) are shown once. Each is stored as HMAC-SHA256
  over the user identifier and the code, keyed with 32 random bytes drawn for that user and kept encrypted with Data
  Protection: a database copy alone does not allow guesses to be tested offline, and the same code never hashes the
  same for two users. Each code works once.
- Authenticator secrets and recovery code keys are encrypted with ASP.NET Core Data Protection. Persist the key ring
  (for example `AddDataProtection().PersistKeysToDbContext<...>()` or a shared directory) so they stay readable after
  a restart and on every instance. A value the key ring cannot decrypt is logged as an error (never its content) and
  its codes are refused (400 `invalid_two_factor_code`) instead of failing the request; a lost key ring makes both the
  authenticator and the recovery codes unusable, and an administrator then resets the authenticator.

### Administration

The `admin/*` routes need an administrator (403 otherwise): list users, disable or enable an account (disabling
closes its sessions), send a password reset link, give or take the administrator flag, manage roles, role
assignments and resource grants. `DELETE admin/users/{userId}/two-factor` turns off the authenticator of a user who
lost it: it deletes the secret and the recovery codes and closes the user's sessions. An administrator never
disables, removes the flag of, or resets the authenticator of their own account through these routes.

### Impersonation

Off by default. With `options.Impersonation.Enabled = true`, an administrator of the application can view the
application as another user: every route then answers exactly as it answers that user, until the actor stops, signs
out, or the time runs out. Members who manage an organization can too only when the host also turns
`options.Impersonation.AllowOrganizationManagers` on (off by default), and then only as members of an organization they
manage. Any user can create an organization and add an existing account to it by e-mail, so turn that option on only
when organizations and their members are created or vetted by the application itself.

```csharp
options.Impersonation.Enabled = true;
options.Impersonation.AllowOrganizationManagers = false; // default; true lets organization managers view as their members
options.Impersonation.Duration = TimeSpan.FromMinutes(30); // default; between one minute and MaximumDuration (8 hours)
```

| Route | Purpose |
| --- | --- |
| `POST impersonation` | Start: `{ userId, organizationId?, reason }`, answers the target's access token and the end time |
| `POST impersonation/stop` | Stop: answers the actor's own access token |
| `GET impersonations?organizationId=&skip=&take=` | Audit trail, newest first |

- **Who may view as whom.** Nobody views as themselves, as a disabled account, or as an administrator. An
  administrator views any other user; with an organization named, the user must be a member of it. With
  `AllowOrganizationManagers` on (organizations enabled), an organization manager names the organization, which they
  must manage, and views only a member who is
  neither an owner nor a manager in any of their organizations, whose organizations are all managed by the caller, and
  whose permissions (roles, and in `ResourcePermissions` mode grants) the caller also holds in the same scope. The
  check runs again at every token renewal; a renewal that fails it ends the impersonation and gives the actor's token
  back.
- **Refusals.** An actor who is not an administrator gets 403 `forbidden` whatever the request names, before any
  lookup, unless `AllowOrganizationManagers` is on and the actor manages an organization. An organization manager learns nothing about accounts outside the
  organization they name: an organization they do not manage, or that does not exist, is 403 `forbidden` whoever is
  named; inside it, an unknown id and an account that is not a member are the same 404 `not_found` ("No such
  member."); a member they may not view as (administrator, disabled, owner or manager, or holding more than them) is
  403 `forbidden` whatever the reason; naming themselves is 400 `validation_failed`. An administrator, who can list
  every account, gets the precise answers: 404 `not_found` for an unknown user, organization or non-member, 400
  `validation_failed` for themselves or a disabled account, 403 `forbidden` for an administrator.
- **The token.** The impersonation token's `sub` is the target and its `sid` the actor's session; it carries the
  actor in the RFC 8693 `act` claim (`{ sub, email, name }`) and the impersonation id in `oe_imp`. On the server,
  `User.GetIdentityActorId()`, `GetIdentityImpersonationId()` and `IsIdentityImpersonation()` read them. Every
  request checks that the impersonation is still running for that session; while it runs, the actor's ordinary
  tokens of that session are refused. Session renewal keeps answering impersonation tokens until the end.
- **The end.** Stop, sign-out, session revocation, the configured duration (never past the session's own end) or a
  new start on the same session. Every end is written once in the audit row with its reason (`stopped`,
  `signed_out`, `expired`, `session_ended`, `no_longer_allowed`, `replaced`, `disabled`).
- **Kill switch.** Turning `Impersonation.Enabled` off (and restarting the host) refuses every running impersonation
  token at once; the actor's next renewal ends the impersonation as `disabled` and answers the actor's own token.
  Turning `AllowOrganizationManagers` off the same way refuses at once the tokens of the impersonations organization
  managers started; their next renewal ends them as `no_longer_allowed`, even when the manager became an administrator
  since. Those an administrator started keep running.
- **Blocked while viewing as someone** (403 `impersonation_restricted`): changing the profile, the password or the
  authenticator, starting another impersonation, reading the audit trail, creating an organization, adding or removing
  a member or changing a member's roles, and every `admin/*` route. Mark the
  application's own sensitive routes (keys, credentials, payment details) with `RequireNoImpersonation()` (namespace
  `LyraEuropa.Identity.Routing`).
- **Audit.** One row per impersonation (`identity_impersonations` by default): actor and target ids and addresses,
  organization, reason (required, 500 characters at most), remote address, start, planned end, end and its reason.
  Administrators read every row. With `AllowOrganizationManagers` on, organization managers read the rows of an
  organization they manage, without the remote address of the rows an administrator started (the reason stays visible
  to them); with it off, they get the 403 `forbidden` of any other user. Rows are never deleted by the
  package. Add the table to the host's migration (or `EnsureCreated`).

The threats considered and their answers are in [docs/security/impersonation-threat-model.md](docs/security/impersonation-threat-model.md).

### Behind a reverse proxy

Rate limiting is per remote address: configure the forwarded headers middleware so the address is the client's.

## Client (`LyraEuropa.Identity.Blazor`)

```csharp
builder.Services.AddLyraIdentityClient(options =>
    options.ApiBaseAddress = new Uri("https://api.example.com/"));

// The application's own API client gets the bearer token and the current organization.
builder.Services.AddHttpClient("Api", client => client.BaseAddress = new Uri("https://api.example.com/"))
    .AddLyraIdentityBearer();
```

```razor
<Router AppAssembly="typeof(App).Assembly" AdditionalAssemblies="new[] { typeof(IdentitySession).Assembly }">
    <Found Context="routeData">
        <AuthorizeRouteView RouteData="routeData" DefaultLayout="typeof(MainLayout)">
            <NotAuthorized>
                <RedirectToLogin />
            </NotAuthorized>
        </AuthorizeRouteView>
    </Found>
</Router>
```

- `IdentitySession` holds the access token in memory and renews it from the session cookie shortly before it
  expires (`RenewBeforeExpiry`, plus a random `RenewalJitter` of up to 15 seconds so several tabs do not renew at
  the same instant), so long-lived connections never wait on an expired token. Concurrent callers share one renewal.
- `IdentityBearerHandler` adds the token and the current organization (`CurrentOrganization`) only to requests sent
  to the origin of `ApiBaseAddress` or to one of `TrustedOrigins`; any other address (a CDN, an avatar host, a
  webhook) gets neither. When the server refuses the token (401 with a `WWW-Authenticate: Bearer` challenge) it
  renews once and sends the request again; a second refusal ends the session. A 401 without that challenge comes
  from the application and is returned as is, never replayed. A server on another origin must expose that header
  to the browser (`WithExposedHeaders("WWW-Authenticate")` in its CORS policy).
- `CurrentOrganization` is cleared when the session ends, so the next user of the same tab does not inherit it.
- `RedirectToLogin` sends an anonymous user to the sign-in page with a return address, and shows "no access" to a
  signed-in user without the right. The sign-in page only follows a return address that stays on the application.
- `IdentityClientPolicies.Administrator` is registered for pages that only administrators see. It decides what the
  interface shows; the server checks every call again.
- The session is a singleton that holds one user's token: `AddLyraIdentityClient` throws
  `PlatformNotSupportedException` outside a browser, so it cannot be shared by every user of a Blazor Server or
  prerendering process.

`IdentityApiClient` (account), `IdentityAdminClient` (administration), `IdentityOrganizationClient`
(organizations) and `IdentityImpersonationClient` (impersonation, which also swaps the session's token and the
current organization) return an `IdentityCallResult` with the HTTP status and the error code of the problem details;
`IdentityMessages.Describe` turns a code into an English sentence. A server that cannot be reached gives the
`unreachable` code (and an anonymous authentication state) instead of an exception.

`IdentityApiClient.LogoutAsync` forgets the access token whatever the server answers, and a renewal still in flight
cannot sign the user back in. Only a successful answer closes the session cookie, though: when it fails, reloading
the page renews the session from the cookie. Check the result and tell the user, as the demo layout does, so a shared
computer is not left signed in.

### Pages

The pages are plain semantic HTML with `oe-identity-*` classes and no style of their own, so any design system can
dress them. Their texts are in English.

| Path | Page |
| --- | --- |
| `/account/login` | Sign-in, with the authenticator step |
| `/account/register` | Account creation |
| `/account/forgot-password` | Reset link request |
| `/account/reset-password?token=` | New password from a reset link |
| `/account/confirm-email?token=` | Address confirmation |
| `/account/profile` | Display name, password, authenticator |
| `/account/organizations` | The user's organizations, choosing the one to work in, members, new organization |
| `/admin/users` | Administrators: search, disable, administrator flag, reset link, application-wide roles |
| `/admin/roles` | Administrators: roles and their permissions |
| `/admin/impersonations` | Administrators: audit trail of impersonations |

With impersonation on, `/admin/users` offers "View as" on enabled users who are not administrators, and
`/account/organizations` on the other members of the shown organization when the user manages it
(`OrganizationMembership.Manages`) and is an administrator or the server allows organization managers
(`IdentityFeatures.ImpersonationByOrganizationManagers`); both ask for the reason. Put
`<ImpersonationBanner />` in the layout, above the body: while the user views as someone, it says who they view as
and who they really are, with a button that stops (`StoppedPath`, `/` by default). It renders nothing otherwise.
`ImpersonationClaims.ReadActor` reads the actor for any other display.

## Demo

`samples/` holds a host and a WebAssembly client that exercise every flow in a browser; see
[samples/README.md](samples/README.md).

## Testing

`tests/LyraEuropa.Identity.Tests` drives the server through the real HTTP pipeline on SQLite in memory;
`tests/LyraEuropa.Identity.Blazor.Tests` renders the client with bUnit. CI runs both on net10.0 and net11.0, and two
gates read the coverlet Cobertura reports of the net11.0 runs, merged over both test projects:

- **Coverage** (`eng/Test-Coverage.ps1`): every line and every branch of a shipped source file must run. A file listed
  in `eng/coverage-baseline.json` may keep its gaps but only shrink them, and the gate fails until the baseline is
  lowered to match; a gap no test can reach goes in `eng/coverage-exceptions.json` with its reason.
- **CRAP** (`eng/Test-Crap.ps1`): no method scores above 30, where CRAP = complexity² × (1 − line coverage)³ +
  complexity; generated code is left out, and an exception in `eng/crap-exceptions.json` needs a reason and a
  complexity ceiling. `eng/Test-CrapFixtures.ps1` proves that the gate rejects each kind of fault.

```powershell
dotnet build LyraEuropa.Identity.slnx -c Release
foreach ($suite in 'LyraEuropa.Identity.Tests', 'LyraEuropa.Identity.Blazor.Tests') {
    dotnet test --project tests/$suite/$suite.csproj -c Release --framework net11.0 --no-build `
        --report-trx --results-directory artifacts/coverage/$suite --coverlet --coverlet-output-format cobertura `
        --coverlet-include '[LyraEuropa.Identity]*' --coverlet-include '[LyraEuropa.Identity.Contracts]*' `
        --coverlet-include '[LyraEuropa.Identity.Blazor]*'
}
./eng/Test-Coverage.ps1 -CoverageRoot artifacts/coverage
./eng/Test-Crap.ps1 -CoverageRoot artifacts/coverage
node eng/Show-CoverageGaps.mjs artifacts/coverage [file filter]   # every uncovered line, with its source
```

After new tests close gaps, `./eng/Test-Coverage.ps1 -CoverageRoot artifacts/coverage -UpdateBaseline` rewrites the
baseline; it refuses any gap that grew or that is not listed yet. Delete `artifacts/coverage` before a new run: each
gate expects exactly one report per test project.

## Known limitations

- Adding a member to an organization needs no consent from that user: an owner adds any existing account by its
  address, and the answer tells whether the address has an account. Invitations accepted by the invited user are not
  in 1.0.
- E-mails are sent during the request through `IIdentityEmailSender`: a slow or failing mail service makes the reset
  and confirmation answers slower or failing for existing accounts only, and the registration answer different in time
  for a new and a known address. Queue the mail in the sender to avoid it.
- Without required e-mail confirmation, registration tells whether an address has an account (`email_taken`).
- Registering a known address sends its owner a password reset link: the volume is bounded by the rate limit of the
  registration route.
- `locked_out` is answered only for an existing account.
- The refresh reuse grace lets a copied refresh token, presented within the grace after a rotation while the
  successor is unused, obtain access tokens and a refresh token until the browser refreshes next: that refresh presents
  the withdrawn successor and revokes the whole session, for both. Set `Sessions.ReuseGrace` to zero to refuse every
  second use.
- Turning one's own authenticator off keeps the other sessions open (changing the password closes them).
- A member who manages an organization without being an owner can remove, or replace the roles of, a member who holds
  more permissions than they do, owners excepted: only what is assigned is checked against the caller's permissions.
- A recovery code accepted while a parallel failed attempt locks the account is spent even though that sign-in is then
  refused.
- The serialization of member changes is proven on SQLite only; on other providers it relies on the row lock taken by
  the first update of the transaction.
- Losing the Data Protection key ring makes authenticators and recovery codes unusable until an administrator resets
  them.
- Rate limit counters live in the memory of each instance: behind N instances the effective limit is N times higher,
  and a restart resets them.
- With organizations enabled, the organization check runs first in the pipeline, before the application's CORS and
  exception handling middleware: its 400 (invalid `X-Organization-Id`) and 403 (not a member) answers carry no CORS
  headers, so a client on another origin sees them as a network failure (`unreachable`).

## Not in 1.0

- Sign-in with an external provider (Google, Microsoft). The user model keeps the password optional so a provider
  can be added later without breaking stored data.
- Authenticator codes sent by e-mail.
- Organization invitations.
- Localized page texts.

## Dependencies

| Package | Licence | Why |
| --- | --- | --- |
| Microsoft.AspNetCore.App (shared framework) | MIT | Minimal APIs, authorization, Data Protection, password hasher |
| Microsoft.AspNetCore.Authentication.JwtBearer | MIT | Access token validation |
| Microsoft.EntityFrameworkCore, .Relational | MIT | Storage, provider-neutral, set-based updates |
| Microsoft.AspNetCore.Components.Authorization, .Web, .WebAssembly | MIT | Blazor client |
| Microsoft.Extensions.Http | MIT | HTTP client factory |

Tests and demo only (not dependencies of the packages):

| Package | Licence | Why |
| --- | --- | --- |
| xunit.v3 | Apache-2.0 | Test framework |
| Microsoft.Testing.Extensions.TrxReport | MIT | Test result files |
| coverlet.MTP | MIT | Coverage reports for the gates |
| bunit | MIT | Rendering the Blazor pages in tests |
| Microsoft.AspNetCore.Mvc.Testing | MIT | In-memory test server |
| Microsoft.EntityFrameworkCore.Sqlite | MIT | Test and demo database |
| Microsoft.Extensions.TimeProvider.Testing | MIT | Controlled clock in tests |
| Microsoft.AspNetCore.Components.WebAssembly.Server | MIT | Demo host serving the WebAssembly client |

## Licence

EUPL-1.2.
