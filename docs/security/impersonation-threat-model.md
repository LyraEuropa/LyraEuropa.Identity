# Impersonation threat model

Impersonation lets an administrator see the application exactly as another user sees it. This page lists what an
attacker could try against it and what the package does about each threat. The behavior itself is described in the
README, section "Impersonation".

## Assets and actors

- **Actor**: the signed-in user who starts the impersonation. An administrator of the application, or, only when the
  host turns `Impersonation.AllowOrganizationManagers` on, a member who manages an organization.
- **Target**: the user viewed as. Their data becomes readable and writable by the actor through the application's own
  routes for the duration.
- **Audit trail**: the `impersonations` table, the only record of who viewed as whom, when and why.

## Threats

### Privilege escalation

An actor could try to gain rights they do not hold by viewing as a user who holds more.

- The target is resolved on the server from its id; nothing the client sends about the target's rights is read. The
  actor comes from the signed access token and the session row, never from the request body.
- The policy runs on the server at every start and again at every token renewal:
  - nobody views as themselves, as a disabled account or as an administrator;
  - by default only administrators view as someone: any user may create an organization and add an existing account
    to it by e-mail without that account's consent, so letting its managers view as its members would let anyone view
    as any non-administrator. An organization manager views as nobody unless the host turns
    `Impersonation.AllowOrganizationManagers` on, which it should do only when organizations and their members are
    created or vetted by the application itself;
  - with that opt-in, an organization manager views only members of an organization they manage, only with organizations enabled,
    and only a target that is neither an owner nor a manager in any of its organizations, whose organizations are
    all managed by the actor, and whose permissions (roles, and in resource mode grants) are all held by the actor
    in the same scope;
  - an administrator views any other non-administrator, inside the named organization when one is given.
- A renewal that finds the policy no longer met (the target became an administrator, the actor lost the right, the host
  withdrew the opt-in for organization managers) ends the impersonation (`no_longer_allowed`) and gives the actor's own
  token back. Withdrawing the opt-in (and restarting the host) also refuses at once every token of an impersonation an
  organization manager started, as recorded in its audit row (`StartedByAdministrator`), and its next renewal ends it
  (`no_longer_allowed`), even when that manager became an administrator since: the row, not the actor's current rights,
  says who started it.
- While viewing as someone, the routes that change the account itself (profile, password, authenticator), starting
  another impersonation, reading the audit trail, creating an organization, adding or removing a member or changing a
  member's roles, and every `admin/*` route answer 403 `impersonation_restricted`. An application marks its own
  sensitive routes with `RequireNoImpersonation()`.

Limit, actor side: the actor's own rights are re-checked at renewal, not on every request. A right taken from the
actor stops the impersonation at the next renewal, at most one access token lifetime later (15 minutes by default).
Disabling the actor, or closing their session, ends it at the next request.

Limit, target side: the target's rights are not frozen at the start. Every permission check reads the database on each
request, so a role, a resource grant, an ownership or the administrator flag given to the target while the actor views
as them is effective for the actor at once, until the next renewal runs the policy again and ends the impersonation
(`no_longer_allowed`): at most one access token lifetime (`Jwt.AccessTokenLifetime`, 15 minutes by default). The
`admin/*` routes stay refused during that window, since they refuse any impersonation token; the application's own
routes that check a permission or the administrator flag answer as they answer the target. Disabling the target ends
it at once. A host that needs a shorter window shortens the access token lifetime; whoever grants rights to a user
being viewed as should know the window exists.

### Kill switch

A host could need to stop every impersonation at once, for example after a suspected abuse.

- Setting `Impersonation.Enabled` to false (and restarting the host, since options are read once) refuses new starts
  (`feature_disabled`) and every impersonation token at the next request, whatever its expiry.
- The next renewal of the actor's session ends the impersonation with the reason `disabled` and answers the actor's
  own token. An impersonation whose session never renews again keeps no end in its audit row and reads as expired once
  its duration runs out.

### Enumeration

An actor could use the start route to learn which accounts or organizations exist.

- An actor who is not an administrator gets the same 403 `forbidden` whatever the request names, before any user or
  organization is looked up and before the request is validated: by default, and when organizations are off, nobody
  else may view as someone; with `Impersonation.AllowOrganizationManagers` on, the same holds for an actor who manages
  no organization.
- With that opt-in, managing an organization is no high bar: by default any user may create one
  (`Organizations.AnyUserCanCreate`) and manages it at once. An organization manager's request is therefore answered in an order that never depends on an
  account outside the organization it names. First the organization: one it does not manage, or that does not exist,
  is 403 `forbidden` whoever is named. Then the target, looked up only as a member of that organization: an unknown id
  and an account that is not a member are the same 404 `not_found` ("No such member."). Only then the target itself:
  a member the manager may not view as (an administrator, a disabled account, an owner or manager, a member holding
  more than the manager) is one 403 `forbidden`, whatever the reason, because the member listing the manager reads
  (names, addresses and organization roles) shows neither the administrator flag nor the disabled state; naming
  themselves is 400 `validation_failed`. What the manager can tell apart is a member from a non-member of its own
  organization, which that listing already shows.
- An administrator gets the precise answers (`not_found` for an unknown user, organization or non-member,
  `validation_failed` for themselves or a disabled account, `forbidden` for an administrator): the administration
  routes already list every account with these facts.
- Adding a member by address answers the same whether or not an account uses it, but the member listing then shows
  the added account and its display name: what that route and that listing reveal, and what a host can do about it, is
  in [organization-members.md](organization-members.md).
- Limit: the answers are identical and run the same queries for an unknown id and an account outside the
  organization, but their timing is not made constant. The package does not rate limit the start route; a host that
  fears timing measurements limits it (or every signed-in route) itself.

### Token replay

A copied impersonation token could be used after the impersonation ended, or a stale actor token reused during it.

- An impersonation token carries the impersonation id (`oe_imp`) and the actor (`act`). Every request checks that this
  impersonation row is still running, belongs to that session, actor and target, has not expired, and that both
  accounts are enabled and the session open. A stopped, expired, replaced or signed-out impersonation refuses its
  tokens at once, whatever their own expiry.
- While an impersonation runs on a session, the actor's ordinary tokens of that session are refused, so a token
  obtained before the start cannot be used to act outside the impersonation.
- A token signed with another key, or with an unknown impersonation id, is refused like any forged token.

### Session fixation

An attacker could try to make a victim's browser run an impersonation the attacker controls, or attach an
impersonation to another session.

- The impersonation is bound to the session id of the validated token that started it (`sid`). The session cookie is
  neither issued nor changed by the start or the stop: there is no new session identifier for an attacker to fix.
- Only the browser holding that session's refresh cookie renews the impersonation token; signing out ends the
  impersonation (`signed_out`), and revoking the session ends it (`session_ended`).
- The impersonation never outlives the actor's session: its end is the earlier of the configured duration and the
  session's absolute expiry.

### Cross-site request forgery

A third-party page could try to make the actor's browser start or stop an impersonation.

- The start, stop and audit routes accept only a bearer access token in the `Authorization` header. The browser never
  attaches that header by itself, so a cross-site form or image request arrives unauthenticated and is refused.
- The start route reads a JSON body, which a cross-site page can only send after a CORS preflight that the host's CORS
  policy decides.

### Audit tampering

An actor could try to hide or rewrite the trace of what they did.

- The package only ever inserts audit rows and writes their end once: the end is written by a conditional update
  that touches only a row that has not ended yet. No route updates the reason, the actor, the target or the start,
  and no route deletes a row.
- The table has no foreign key to accounts, sessions or organizations, so deleting any of them never deletes the
  trace; the actor and target addresses are copied into the row at the start.
- The reason is required and kept as written (up to 500 characters); the remote address is the connection's, so a
  host behind a proxy configures the forwarded headers middleware.
- The audit trail is readable by administrators (all rows) and, only with `Impersonation.AllowOrganizationManagers` on,
  by organization managers (their organizations only), never while viewing as someone. With the option off, an
  organization manager gets the same 403 `forbidden` as any other user, whatever organization it names.

### Audit privacy

The audit trail holds personal data of the actors: an organization manager should not learn more about an
administrator than the record of what they did.

- Whether the actor started as an administrator is written at the start and never changes, so a later promotion or
  demotion does not change what a reader sees.
- An organization manager does not see the remote address of a record an administrator started; administrators see
  every address. The record's other fields stay: the reason is the justification owed to the organization whose member
  was viewed, so actors write it knowing that the organization's managers read it, and keep secrets out of it.

Out of scope: someone with direct write access to the database can change any row; retention and export of the trail
are the host's job.
