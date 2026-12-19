using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Options;

namespace LyraEuropa.Identity.Tests;

/// <summary>Every rule of the startup validation refuses its own unsafe or unusable value, and only that one.</summary>
public sealed class OptionsValidationTests
{
    [Theory]
    [InlineData("minimum-length-zero", "Passwords.MinimumLength")]
    [InlineData("minimum-length-above-maximum", "Passwords.MinimumLength")]
    [InlineData("max-failed-attempts-zero", "Lockout.MaxFailedAttempts")]
    [InlineData("permit-limit-zero", "RateLimiting.PermitLimit")]
    [InlineData("cookie-name-blank", "Sessions.CookieName")]
    [InlineData("table-prefix-null", "TablePrefix")]
    [InlineData("issuer-blank", "Jwt.Issuer")]
    [InlineData("audience-blank", "Jwt.Audience")]
    [InlineData("access-token-lifetime-zero", "must be positive")]
    [InlineData("cleanup-interval-negative", "must be positive")]
    [InlineData("clock-skew-negative", "must be positive")]
    [InlineData("retention-negative", "must be positive")]
    [InlineData("reset-path-relative", "Email.ResetPasswordPath")]
    [InlineData("confirm-path-relative", "Email.ConfirmEmailPath")]
    [InlineData("public-base-url-not-http", "Email.PublicBaseUrl")]
    [InlineData("impersonation-under-a-minute", "Impersonation.Duration")]
    [InlineData("impersonation-above-maximum", "Impersonation.Duration")]
    public async Task Startup_refuses_each_invalid_value_with_its_own_message(string invalid, string expected)
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        var app = Build(
            new HostSettings { Identity = options => Break(options, invalid) },
            connection, TimeProvider.System, invalid == "public-base-url-not-http" ? new FakeEmailSender() : null);

        var failure = await Assert.ThrowsAsync<OptionsValidationException>(() => app.StartAsync(TestContext.Current.CancellationToken));

        Assert.Contains(expected, Assert.Single(failure.Failures), StringComparison.Ordinal);
        await app.DisposeAsync();
    }

    [Fact]
    public async Task Startup_accepts_a_plain_http_public_address_and_zero_skew_and_retention()
    {
        await using var host = await StartAsync(new HostSettings
        {
            WithEmailSender = true,
            Identity = options =>
            {
                options.Email.PublicBaseUrl = "http://localhost:5000";
                options.Jwt.ClockSkew = TimeSpan.Zero;
                options.Sessions.Retention = TimeSpan.Zero;
            },
        });

        var response = await host.GetAsync(IdentityRoutes.Features);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private static readonly Dictionary<string, Action<LyraIdentityOptions>> Breakers = new()
    {
        ["minimum-length-zero"] = options => options.Passwords.MinimumLength = 0,
        ["minimum-length-above-maximum"] = options => options.Passwords.MinimumLength = IdentityPasswordOptions.MaximumLength + 1,
        ["max-failed-attempts-zero"] = options => options.Lockout.MaxFailedAttempts = 0,
        ["permit-limit-zero"] = options => options.RateLimiting.PermitLimit = 0,
        ["cookie-name-blank"] = options => options.Sessions.CookieName = " ",
        ["table-prefix-null"] = options => options.TablePrefix = null!,
        ["issuer-blank"] = options => options.Jwt.Issuer = " ",
        ["audience-blank"] = options => options.Jwt.Audience = string.Empty,
        ["access-token-lifetime-zero"] = options => options.Jwt.AccessTokenLifetime = TimeSpan.Zero,
        ["cleanup-interval-negative"] = options => options.Sessions.CleanupInterval = TimeSpan.FromMinutes(-1),
        ["clock-skew-negative"] = options => options.Jwt.ClockSkew = TimeSpan.FromSeconds(-1),
        ["retention-negative"] = options => options.Sessions.Retention = TimeSpan.FromDays(-1),
        ["reset-path-relative"] = options => options.Email.ResetPasswordPath = "reset?token=",
        ["confirm-path-relative"] = options => options.Email.ConfirmEmailPath = "confirm?token=",
        ["public-base-url-not-http"] = options => options.Email.PublicBaseUrl = "ftp://files.example.test",
        ["impersonation-under-a-minute"] = options => options.Impersonation.Duration = TimeSpan.FromSeconds(59),
        ["impersonation-above-maximum"] = options => options.Impersonation.Duration = IdentityImpersonationOptions.MaximumDuration + TimeSpan.FromSeconds(1),
    };

    private static void Break(LyraIdentityOptions options, string invalid)
    {
        if (!Breakers.TryGetValue(invalid, out var breaker))
        {
            throw new ArgumentOutOfRangeException(nameof(invalid), invalid, "Unknown case.");
        }

        breaker(options);
    }
}
