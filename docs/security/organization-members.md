# Organization members: account discovery and consent

This page states what the member routes of an organization reveal about the accounts of the application, what the
package does about it, and what it leaves to the host. The behavior itself is described in the README, section
"Organizations".

## Assets and actors

- **Caller**: a signed-in user who manages an organization. By default any user may create an organization
  (`Organizations.AnyUserCanCreate`) and manages it at once.
- **Account**: any account of the application, known to the caller only by an address it guesses or already has.
- **What is protected**: whether an address has an account, and the display name of that account.

## Threats and answers

### Enumeration through the add route

A caller could add addresses one after the other and read the answers to learn which addresses have an account.

- `POST organizations/{organizationId}/members` answers 204 with no body whether or not an account uses the address.
  An address no account uses changes nothing; when e-mail confirmation is required, an account whose address is not
  confirmed is treated exactly like an address no account uses.
- Every refusal that does not depend on the account comes before the account is looked up, so it is the same for
  every address: an unknown organization or role (404 `not_found`), a caller who may not manage the organization or
  may not hand out the roles named (403 `forbidden`), a missing or malformed address or too many roles (400
  `validation_failed`).
- The only refusals that come after the lookup concern an account that is already a member: changing the roles of an
  owner without being one (403 `forbidden`) and leaving the organization without an owner (409 `last_owner`). The
  member listing the caller reads already shows these members and their roles.

### Enumeration through the member listing (limit)

The add route is not the only place where the answer shows. An account that was added appears in the member listing
(`GET organizations/{organizationId}/members`), with its address and its display name, to every member of the
organization, the caller included. A caller who adds an address and then reads the listing therefore learns whether
the address has an account and, when it has, its display name. The answer of the add route being uniform does not
change that.

Closing it needs the account's consent before it shows up anywhere: an invitation the account accepts, with pending
invitations listed by the address only. The package does not have that flow; it is a product change, not a fix of the
current routes.

The timing of the add route is not made constant either: adding an existing account writes rows, an address no account
uses does not. Since the listing answers the same question outright, the package does not pad the timing.

What a host can do today:

- Set `Organizations.AnyUserCanCreate` to false: only administrators create organizations, so only the people they make
  managers can add accounts, and an administrator can list every account anyway.
- Rate limit the member routes (or every signed-in route) and watch for a caller adding many addresses.
- Keep display names free of data the account would not show to strangers, or tell users that the members of their
  organizations see their name and address.

### Viewing as an added account

An account added without its consent must not become an account its adder can act as. Impersonation is reserved to
administrators by default for this reason; see the impersonation threat model,
[impersonation-threat-model.md](impersonation-threat-model.md).
