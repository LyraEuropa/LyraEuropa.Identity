using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;

namespace LyraEuropa.Identity.Tests;

public sealed class HostingTests
{
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("only-31-bytes-long-signing-key!")]
    public async Task Startup_refuses_a_missing_or_short_signing_key(string? key)
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        var app = Build(new HostSettings { Identity = options => options.Jwt.SigningKey = key }, connection, TimeProvider.System, null);

        var failure = await Assert.ThrowsAsync<OptionsValidationException>(() => app.StartAsync(TestContext.Current.CancellationToken));

        Assert.Contains("Jwt.SigningKey", failure.Message, StringComparison.Ordinal);
        await app.DisposeAsync();
    }

    [Fact]
    public async Task Startup_refuses_required_confirmation_without_an_email_sender()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        var app = Build(new HostSettings { Identity = options => options.Email.ConfirmationMode = EmailConfirmationMode.Required }, connection, TimeProvider.System, null);

        var failure = await Assert.ThrowsAsync<OptionsValidationException>(() => app.StartAsync(TestContext.Current.CancellationToken));

        Assert.Contains("IIdentityEmailSender", failure.Message, StringComparison.Ordinal);
        await app.DisposeAsync();
    }

    [Theory]
    [InlineData(EmailConfirmationMode.Automatic, false)]
    [InlineData(EmailConfirmationMode.Optional, true)]
    public async Task Startup_refuses_bootstrap_administrators_with_open_registration_and_no_required_confirmation(EmailConfirmationMode mode, bool withSender)
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        var app = Build(
            new HostSettings
            {
                Identity = options =>
                {
                    options.Email.ConfirmationMode = mode;
                    options.BootstrapAdministrators.Add("boss@example.test");
                },
            },
            connection, TimeProvider.System, withSender ? new FakeEmailSender() : null);

        var failure = await Assert.ThrowsAsync<OptionsValidationException>(() => app.StartAsync(TestContext.Current.CancellationToken));

        Assert.Contains("BootstrapAdministrators", failure.Message, StringComparison.Ordinal);
        await app.DisposeAsync();
    }

    [Fact]
    public async Task Startup_accepts_bootstrap_administrators_when_registration_is_closed_or_confirmation_required()
    {
        await using (var closed = await StartAsync(new HostSettings
        {
            Identity = options =>
            {
                options.BootstrapAdministrators.Add("boss@example.test");
                options.RegistrationOpen = false;
            },
        }))
        {
            Assert.Equal(HttpStatusCode.OK, (await closed.GetAsync(IdentityRoutes.Features)).StatusCode);
        }

        await using var confirmed = await StartAsync(new HostSettings { WithEmailSender = true, Identity = options => options.BootstrapAdministrators.Add("boss@example.test") });
        Assert.Equal(HttpStatusCode.OK, (await confirmed.GetAsync(IdentityRoutes.Features)).StatusCode);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(121)]
    public async Task Startup_refuses_a_reuse_grace_below_zero_or_above_two_minutes(int seconds)
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        var app = Build(new HostSettings { Identity = options => options.Sessions.ReuseGrace = TimeSpan.FromSeconds(seconds) }, connection, TimeProvider.System, null);

        var failure = await Assert.ThrowsAsync<OptionsValidationException>(() => app.StartAsync(TestContext.Current.CancellationToken));

        Assert.Contains("Sessions.ReuseGrace", failure.Message, StringComparison.Ordinal);
        await app.DisposeAsync();
    }

    [Fact]
    public async Task Startup_refuses_an_email_sender_without_a_public_address()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        var app = Build(new HostSettings { Identity = options => options.Email.PublicBaseUrl = null }, connection, TimeProvider.System, new FakeEmailSender());

        var failure = await Assert.ThrowsAsync<OptionsValidationException>(() => app.StartAsync(TestContext.Current.CancellationToken));

        Assert.Contains("PublicBaseUrl", failure.Message, StringComparison.Ordinal);
        await app.DisposeAsync();
    }

    [Fact]
    public async Task A_legacy_hash_signs_in_and_is_replaced_by_the_default_format()
    {
        var userId = Guid.NewGuid();
        await using var host = await StartAsync(new HostSettings
        {
            Services = services => services.AddSingleton<IIdentityPasswordHasher, LegacyPrefixHasher>(),
            Seed = async db =>
            {
                db.Add(new LyraUser
                {
                    Id = userId, Email = "old@example.test", NormalizedEmail = "OLD@EXAMPLE.TEST", DisplayName = "Old",
                    PasswordHash = LegacyPrefixHasher.Prefix + Password, CreatedAt = DateTime.UtcNow,
                });
                await db.SaveChangesAsync(TestContext.Current.CancellationToken);
            },
        });

        var first = await host.LoginAsync("old@example.test");
        var hash = await host.WithDbAsync(db => db.Set<LyraUser>().Where(user => user.Id == userId).Select(user => user.PasswordHash).SingleAsync(TestContext.Current.CancellationToken));
        var second = await host.LoginAsync("old@example.test");
        var wrong = await host.LoginAsync("old@example.test", "legacy:" + Password);

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.False(hash!.StartsWith(LegacyPrefixHasher.Prefix, StringComparison.Ordinal));
        Assert.Equal(PasswordVerificationResult.Success, new IdentityPasswordHasher().VerifyHashedPassword(hash, Password));
        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
    }

    [Fact]
    public async Task Passwords_are_stored_hashed()
    {
        await using var host = await StartAsync();
        await host.RegisterAsync("hashed@example.test");

        var hash = await host.WithDbAsync(db => db.Set<LyraUser>().Select(user => user.PasswordHash).SingleAsync(TestContext.Current.CancellationToken));

        Assert.DoesNotContain(Password, hash!, StringComparison.Ordinal);
        Assert.Equal(PasswordVerificationResult.Success, new IdentityPasswordHasher().VerifyHashedPassword(hash!, Password));
    }

    [Fact]
    public async Task Rate_limiting_answers_429_past_the_limit_per_endpoint()
    {
        await using var host = await StartRateLimitedAsync();

        var first = await host.LoginAsync("limited@example.test");
        var second = await host.LoginAsync("limited@example.test");
        var third = await host.LoginAsync("limited@example.test");
        var otherEndpoint = await host.PostAsync(IdentityRoutes.ForgotPassword, new ForgotPasswordRequest("limited@example.test"));

        Assert.Equal(HttpStatusCode.Unauthorized, first.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, second.StatusCode);
        await AssertProblemAsync(third, HttpStatusCode.TooManyRequests, IdentityErrorCodes.TooManyRequests);
        Assert.Equal(HttpStatusCode.Accepted, otherEndpoint.StatusCode);
    }

    [Theory]
    [InlineData(IdentityRoutes.Register)]
    [InlineData(IdentityRoutes.Login)]
    [InlineData(IdentityRoutes.LoginTwoFactor)]
    [InlineData(IdentityRoutes.ForgotPassword)]
    [InlineData(IdentityRoutes.ResetPassword)]
    [InlineData(IdentityRoutes.ConfirmEmail)]
    [InlineData(IdentityRoutes.ResendConfirmation)]
    public async Task Every_rate_limited_route_answers_429_past_the_limit_for_one_address_only(string route)
    {
        await using var host = await StartRateLimitedAsync();
        var body = RateLimitedBody(route);

        var first = await host.PostAsync(route, body);
        var second = await host.PostAsync(route, body);
        var third = await host.PostAsync(route, body);
        var otherAddress = await PostFromAsync(host, IPAddress.Parse("192.0.2.10"), route, body);

        Assert.NotEqual(HttpStatusCode.TooManyRequests, first.StatusCode);
        Assert.NotEqual(HttpStatusCode.TooManyRequests, second.StatusCode);
        await AssertProblemAsync(third, HttpStatusCode.TooManyRequests, IdentityErrorCodes.TooManyRequests);
        Assert.NotEqual(StatusCodes.Status429TooManyRequests, otherAddress);
    }

    private static Task<IdentityTestHost> StartRateLimitedAsync() =>
        StartAsync(new HostSettings
        {
            Identity = options =>
            {
                options.RateLimiting.Enabled = true;
                options.RateLimiting.PermitLimit = 2;
                options.RateLimiting.Window = TimeSpan.FromMinutes(10);
            },
        });

    private static object RateLimitedBody(string route) => route switch
    {
        IdentityRoutes.Register => new RegisterRequest("limited@example.test", Password, "Limited"),
        IdentityRoutes.Login => new LoginRequest("limited@example.test", Password),
        IdentityRoutes.LoginTwoFactor => new TwoFactorLoginRequest("no-such-token", "000000"),
        IdentityRoutes.ForgotPassword => new ForgotPasswordRequest("limited@example.test"),
        IdentityRoutes.ResetPassword => new ResetPasswordRequest("no-such-token", "a-brand-new-password"),
        IdentityRoutes.ConfirmEmail => new ConfirmEmailRequest("no-such-token", Password),
        _ => new ResendConfirmationRequest("limited@example.test"),
    };

    /// <summary>Posts from a given remote address, which the test client cannot set, and returns the status code.</summary>
    private static async Task<int> PostFromAsync(IdentityTestHost host, IPAddress address, string route, object body)
    {
        var context = await host.App.GetTestServer().SendAsync(
            context =>
            {
                context.Connection.RemoteIpAddress = address;
                context.Request.Method = HttpMethods.Post;
                context.Request.Path = $"{Prefix}/{route}";
                context.Request.ContentType = "application/json";
                context.Request.Body = new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(body, body.GetType(), Json));
            },
            TestContext.Current.CancellationToken);
        return context.Response.StatusCode;
    }

    [Fact]
    public async Task The_cleanup_deletes_ended_sessions_and_keeps_active_ones()
    {
        await using var host = await StartAsync();
        var gone = await host.SignInAsync("gone@example.test");
        await host.SendAsync(HttpMethod.Post, IdentityRoutes.Logout, cookie: gone.Cookie, guard: true);
        host.Time.Advance(TimeSpan.FromDays(8));
        var active = await host.SignInAsync("active@example.test");

        int deleted;
        await using (var scope = host.App.Services.CreateAsyncScope())
        {
            deleted = await scope.ServiceProvider.GetRequiredService<SessionCleaner>().CleanAsync(TestContext.Current.CancellationToken);
        }

        var sessions = await host.WithDbAsync(db => db.Set<LyraSession>().ToListAsync(TestContext.Current.CancellationToken));
        Assert.Equal(2, deleted);
        Assert.Equal(active.UserId, Assert.Single(sessions).UserId);
        Assert.Equal(HttpStatusCode.OK, (await host.RefreshAsync(active.Cookie)).StatusCode);
    }

    [Fact]
    public async Task The_ready_made_context_maps_prefixed_tables_and_serves_the_api()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync(TestContext.Current.CancellationToken);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        builder.Services.AddSingleton<TimeProvider>(new FakeTimeProvider(DateTimeOffset.UtcNow));
        builder.Services.AddLyraIdentity(db => db.UseSqlite(connection), options =>
        {
            options.Jwt.SigningKey = SigningKey;
            options.TablePrefix = "auth_";
            options.Sessions.CleanupEnabled = false;
        });
        await using var app = builder.Build();
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<LyraIdentityDbContext>();
            await db.Database.EnsureCreatedAsync(TestContext.Current.CancellationToken);
            Assert.Equal("auth_users", db.Model.FindEntityType(typeof(LyraUser))!.GetTableName());
        }

        app.MapLyraIdentity("/identity");
        await app.StartAsync(TestContext.Current.CancellationToken);
        var client = app.GetTestClient();

        var register = await client.PostAsJsonAsync("/identity/register", new RegisterRequest("ready@example.test", Password, "Ready"), TestContext.Current.CancellationToken);
        var login = await client.PostAsJsonAsync("/identity/login", new LoginRequest("ready@example.test", Password), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, register.StatusCode);
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        Assert.Equal("/identity/session", CookieOf(login)!.Attributes["path"]);
        await app.StopAsync(TestContext.Current.CancellationToken);
    }
}
