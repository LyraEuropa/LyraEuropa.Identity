using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>Starts, stops and inspects impersonations through the API, and forges tokens signed with the host key.</summary>
public static class ImpersonationActions
{
    public const string Reason = "Support ticket 42: the user cannot see the reports.";
    public const string WhoAmI = "/app/who-am-i";

    /// <summary>
    /// A host with impersonation on for administrators and, through the explicit opt-in, for organization managers too, organizations on,
    /// in the given mode, with an endpoint that echoes user and actor. <see cref="AdministratorsOnlySettings"/> keeps the package default.
    /// </summary>
    public static HostSettings Settings(IdentityAuthorizationMode mode = IdentityAuthorizationMode.None, Action<LyraIdentityOptions>? more = null) =>
        AdministratorsOnlySettings(mode, options =>
        {
            options.Impersonation.AllowOrganizationManagers = true;
            more?.Invoke(options);
        });

    /// <summary>
    /// A host with impersonation on and organizations on, organization managers left at the package default (not allowed), in the given
    /// mode, with an endpoint that echoes user and actor.
    /// </summary>
    public static HostSettings AdministratorsOnlySettings(IdentityAuthorizationMode mode = IdentityAuthorizationMode.None, Action<LyraIdentityOptions>? more = null) => new()
    {
        Identity = options =>
        {
            options.Impersonation.Enabled = true;
            options.Organizations.Enabled = true;
            options.AuthorizationMode = mode;
            more?.Invoke(options);
        },
        Map = app =>
        {
            app.MapGet(WhoAmI, (System.Security.Claims.ClaimsPrincipal user) => Microsoft.AspNetCore.Http.Results.Ok(
                    new WhoAmIAnswer(user.GetIdentityUserId(), user.GetIdentityActorId(), user.GetIdentityImpersonationId(), user.IsIdentityImpersonation())))
                .RequireAuthorization(LyraIdentityDefaults.SignedInPolicy);
            app.MapPost("/app/api-keys", () => Microsoft.AspNetCore.Http.Results.Ok("key"))
                .RequireAuthorization(LyraIdentityDefaults.SignedInPolicy).RequireNoImpersonation();
        },
    };

    public static Task<HttpResponseMessage> StartImpersonationAsync(
        this IdentityTestHost host, TestSession actor, Guid targetId, Guid? organizationId = null, string reason = Reason) =>
        host.PostAsync(IdentityRoutes.Impersonation, new StartImpersonationRequest(targetId, organizationId, reason), actor.AccessToken);

    public static async Task<ImpersonationResponse> ImpersonateAsync(this IdentityTestHost host, TestSession actor, Guid targetId, Guid? organizationId = null) =>
        await ReadAsync<ImpersonationResponse>(await host.StartImpersonationAsync(actor, targetId, organizationId));

    public static async Task<WhoAmIAnswer> WhoAmIAsync(this IdentityTestHost host, string accessToken) =>
        await ReadAsync<WhoAmIAnswer>(await host.GetAsync(WhoAmI, accessToken));

    public static Task<List<LyraImpersonation>> AuditRowsAsync(this IdentityTestHost host) =>
        host.WithDbAsync(db => db.Set<LyraImpersonation>().AsNoTracking().OrderBy(row => row.StartedAt).ToListAsync(TestContext.Current.CancellationToken));

    public static async Task<LyraImpersonation> SingleAuditRowAsync(this IdentityTestHost host) => Assert.Single(await host.AuditRowsAsync());

    /// <summary>Adds an existing account to an organization with the given roles, as its manager does.</summary>
    public static async Task AddMemberAsync(this IdentityTestHost host, TestSession manager, Guid organizationId, string email, params Guid[] roleIds)
    {
        var response = await host.PostAsync(AdminActions.Members(organizationId), new AddOrganizationMemberRequest(email, roleIds), manager.AccessToken);
        Assert.True(response.IsSuccessStatusCode, await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    /// <summary>Disables an account directly in the database, leaving its sessions alone.</summary>
    public static Task<int> SetDisabledAsync(this IdentityTestHost host, Guid userId) =>
        host.WithDbAsync(db => db.Set<LyraUser>().Where(user => user.Id == userId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(user => user.IsDisabled, true), TestContext.Current.CancellationToken));

    /// <summary>The owner role the host created at startup.</summary>
    public static Task<Guid> OwnerRoleIdAsync(this IdentityTestHost host) =>
        host.WithDbAsync(db => db.Set<LyraRole>().Where(role => role.IsOwnerRole).Select(role => role.Id).SingleAsync(TestContext.Current.CancellationToken));

    /// <summary>Runs one of the package's own services in a fresh scope, the way an endpoint does.</summary>
    public static async Task<T> WithServiceAsync<TService, T>(this IdentityTestHost host, Func<TService, Task<T>> action)
        where TService : notnull
    {
        await using var scope = host.App.Services.CreateAsyncScope();
        return await action(scope.ServiceProvider.GetRequiredService<TService>());
    }

    /// <summary>The claims of a token's payload, as the server wrote them.</summary>
    public static JsonElement Payload(string accessToken)
    {
        var segment = accessToken.Split('.')[1].Replace('-', '+').Replace('_', '/');
        segment = segment.PadRight(segment.Length + ((4 - (segment.Length % 4)) % 4), '=');
        return JsonDocument.Parse(Convert.FromBase64String(segment)).RootElement.Clone();
    }

    /// <summary>
    /// Signs again, with the host key, the claims of a real token after <paramref name="edit"/> changed them: a request an attacker who
    /// stole the signing key could not even need, used here to show the server checks the database and not only the signature.
    /// </summary>
    public static string Forge(string accessToken, Action<Dictionary<string, object>> edit)
    {
        var claims = new Dictionary<string, object>(StringComparer.Ordinal);
        DateTime? expires = null;
        foreach (var property in Payload(accessToken).EnumerateObject())
        {
            switch (property.Name)
            {
                case "exp":
                    expires = DateTimeOffset.FromUnixTimeSeconds(property.Value.GetInt64()).UtcDateTime;
                    break;
                case "iat" or "nbf" or "iss" or "aud":
                    break;
                default:
                    claims[property.Name] = property.Value.ValueKind == JsonValueKind.Object
                        ? property.Value.EnumerateObject().ToDictionary(inner => inner.Name, inner => (object)inner.Value.GetString()!, StringComparer.Ordinal)
                        : property.Value.GetString()!;
                    break;
            }
        }

        edit(claims);
        var handler = new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false };
        return handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = "OmniEurope.Identity",
            Audience = "OmniEurope.Identity",
            Expires = expires,
            Claims = claims,
            SigningCredentials = new SigningCredentials(new SymmetricSecurityKey(Encoding.UTF8.GetBytes(SigningKey)), SecurityAlgorithms.HmacSha256),
        });
    }

    public static Dictionary<string, object> Actor(Guid userId) => new(StringComparer.Ordinal)
    {
        ["sub"] = userId.ToString(),
        ["email"] = "someone@example.test",
        ["name"] = "Someone",
    };
}

public sealed record WhoAmIAnswer(Guid? UserId, Guid? ActorId, Guid? ImpersonationId, bool Impersonating);
