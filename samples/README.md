# Demo

A host that serves the identity API, a small notes API protected by permissions, and a Blazor WebAssembly client, on one origin.
It exists to try the three authorization modes, with and without organizations, in a real browser.

## Run it

```powershell
dotnet run --project samples/LyraEuropa.Identity.Demo --launch-profile demo -- --Demo:AuthorizationMode=Roles --Demo:Organizations=true
```

Then open `http://localhost:5280`.

| Setting | Values | Default |
| --- | --- | --- |
| `Demo:AuthorizationMode` | `None`, `Roles`, `ResourcePermissions` | `Roles` |
| `Demo:Organizations` | `true`, `false` | `true` |
| `Demo:Impersonation` | `true`, `false` | `true` |
| `Demo:Administrator` | e-mail address promoted once confirmed | `admin@demo.test` |
| `Demo:SigningKey` | base64 key of at least 32 bytes | random at each start |
| `Demo:PublicBaseUrl` | address used in e-mail links | `http://localhost:5280` |

Data lives in `samples/LyraEuropa.Identity.Demo/App_Data` (SQLite database and Data Protection keys), ignored by Git.
Delete that folder to start from an empty database.

## Try it

1. Create an account with the administrator address, `admin@demo.test`, and a password of at least 10 characters.
2. The demo does not send e-mails: it keeps them. Open `http://localhost:5280/demo/outbox` and follow the confirmation link.
3. Sign in. The administrator sees the Users and Roles pages; create a role with `notes.read` and give it to another account.
4. Create a second account: without a role it is refused the notes (HTTP 403) and the administration pages.
5. Create an organization, work in it: the notes shown are the notes of that organization only.
6. Turn the authenticator on from the Account page, then sign out and sign in again with a code or a recovery code.
7. Use "Forgot your password?" and follow the reset link from the outbox.
8. As the administrator, open Users and choose "View as" on the second account, give a reason and start: the banner
   says whose view you see, the pages and notes are that account's, and the Account page refuses changes. "Stop viewing
   as this user" gives your own view back; the Impersonations page lists the record with its reason and end.

The outbox endpoint and the random signing key are demo shortcuts: a real host registers an `IIdentityEmailSender` that sends
mail, and reads its signing key from a secret store.
