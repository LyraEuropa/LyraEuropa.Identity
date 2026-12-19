using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;

namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>A real ASP.NET Core pipeline over an in-memory SQLite database, a fake clock and, optionally, a fake e-mail sender.</summary>
public sealed class IdentityTestHost : IAsyncDisposable
{
    public const string Password = "correct-horse-battery";
    public static readonly string SigningKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
    public const string PublicBaseUrl = "https://app.example.test";
    public const string Prefix = IdentityRoutes.DefaultPrefix;

    private readonly SqliteConnection connection;

    private IdentityTestHost(WebApplication app, SqliteConnection connection, FakeTimeProvider time, FakeEmailSender? email)
    {
        App = app;
        this.connection = connection;
        Time = time;
        Email = email;
        Client = app.GetTestClient();
    }

    public static JsonSerializerOptions Json { get; } = new(JsonSerializerDefaults.Web);

    public WebApplication App { get; }

    public HttpClient Client { get; }

    public FakeTimeProvider Time { get; }

    public FakeEmailSender? Email { get; }

    public static async Task<IdentityTestHost> StartAsync(HostSettings? settings = null)
    {
        settings ??= new HostSettings();
        // A shared in-memory database lives while one connection to it stays open: this one, closed when the host is disposed.
        var connection = new SqliteConnection(settings.ConnectionPerContext ? $"Data Source=identity-{Guid.NewGuid():N};Mode=Memory;Cache=Shared" : "Data Source=:memory:");
        await connection.OpenAsync();
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 3, 2, 9, 0, 0, TimeSpan.Zero));
        var email = settings.WithEmailSender ? new FakeEmailSender() : null;
        var app = Build(settings, connection, time, email);
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TestDbContext>();
            await db.Database.EnsureCreatedAsync();
            if (settings.Seed is not null)
            {
                await settings.Seed(db);
            }
        }

        app.MapLyraIdentity();
        TestAppEndpoints.Map(app);
        settings.Map?.Invoke(app);
        await app.StartAsync();
        return new IdentityTestHost(app, connection, time, email);
    }

    public static WebApplication Build(HostSettings settings, SqliteConnection connection, TimeProvider time, IIdentityEmailSender? email)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = Environments.Development });
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        builder.Services.AddSingleton(time);
        builder.Services.AddSingleton<IDataProtectionProvider>(new EphemeralDataProtectionProvider());
        builder.Services.AddDbContext<TestDbContext>(options =>
        {
            if (settings.ConnectionPerContext)
            {
                options.UseSqlite(connection.ConnectionString);
            }
            else
            {
                options.UseSqlite(connection);
            }
        });
        if (email is not null)
        {
            builder.Services.AddSingleton<IIdentityEmailSender>(email);
        }

        settings.Services?.Invoke(builder.Services);
        builder.Services.AddLyraIdentity<TestDbContext>(options =>
        {
            options.Jwt.SigningKey = SigningKey;
            options.Email.PublicBaseUrl = PublicBaseUrl;
            options.RateLimiting.Enabled = false;
            options.Sessions.CleanupEnabled = false;
            options.Permissions.Declare(TestAppEndpoints.ReportRead, TestAppEndpoints.ProjectRead);
            settings.Identity?.Invoke(options);
        });
        return builder.Build();
    }

    public async Task<T> WithDbAsync<T>(Func<TestDbContext, Task<T>> action)
    {
        await using var scope = App.Services.CreateAsyncScope();
        return await action(scope.ServiceProvider.GetRequiredService<TestDbContext>());
    }

    public Task<HttpResponseMessage> SendAsync(
        HttpMethod method, string path, object? body = null, string? accessToken = null, string? cookie = null, bool guard = false, Guid? organization = null)
    {
        var request = new HttpRequestMessage(method, path.StartsWith('/') ? path : $"{Prefix}/{path}");
        if (body is not null)
        {
            request.Content = JsonContent.Create(body, body.GetType(), options: Json);
        }

        if (accessToken is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        }

        if (cookie is not null)
        {
            request.Headers.Add("Cookie", $"oe_identity_session={cookie}");
        }

        if (guard)
        {
            request.Headers.Add(IdentityRoutes.SessionGuardHeader, "1");
        }

        if (organization is not null)
        {
            request.Headers.Add(IdentityRoutes.OrganizationHeader, organization.Value.ToString());
        }

        return Client.SendAsync(request, TestContext.Current.CancellationToken);
    }

    public Task<HttpResponseMessage> PostAsync(string path, object? body = null, string? accessToken = null) =>
        SendAsync(HttpMethod.Post, path, body, accessToken);

    public Task<HttpResponseMessage> GetAsync(string path, string? accessToken = null, Guid? organization = null) =>
        SendAsync(HttpMethod.Get, path, null, accessToken, organization: organization);

    /// <summary>
    /// Registers a new address. When confirmation is required the server answers 202 with no body (whether the address is new or not), so
    /// the profile of the created account is then built from the database by the server's own profile code.
    /// </summary>
    public async Task<UserProfile> RegisterAsync(string email, string password = Password, string displayName = "Test User")
    {
        var response = await PostAsync(IdentityRoutes.Register, new RegisterRequest(email, password, displayName));
        await using var scope = App.Services.CreateAsyncScope();
        if (!scope.ServiceProvider.GetRequiredService<Internal.IdentityFeatureState>().EmailConfirmationRequired)
        {
            Assert.Equal(HttpStatusCode.Created, response.StatusCode);
            return (await response.Content.ReadFromJsonAsync<UserProfile>(Json, TestContext.Current.CancellationToken))!;
        }

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Empty(await response.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        var normalized = Internal.InputRules.NormalizeEmail(email);
        var user = await scope.ServiceProvider.GetRequiredService<TestDbContext>().Set<Data.LyraUser>().AsNoTracking()
            .SingleAsync(candidate => candidate.NormalizedEmail == normalized, TestContext.Current.CancellationToken);
        return await scope.ServiceProvider.GetRequiredService<Internal.UserProfiles>().ToProfileAsync(user, TestContext.Current.CancellationToken);
    }

    public Task<HttpResponseMessage> LoginAsync(string email, string password = Password) =>
        PostAsync(IdentityRoutes.Login, new LoginRequest(email, password));

    /// <summary>Registers (when needed) and signs in; fails the test when no session opens.</summary>
    public async Task<TestSession> SignInAsync(string email, bool register = true, string password = Password)
    {
        var userId = register ? (await RegisterAsync(email, password)).Id : Guid.Empty;
        var response = await LoginAsync(email, password);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var result = (await response.Content.ReadFromJsonAsync<LoginResult>(Json, TestContext.Current.CancellationToken))!;
        Assert.False(result.RequiresTwoFactor);
        var cookie = CookieOf(response);
        Assert.NotNull(cookie);
        if (!register)
        {
            userId = (await ReadAsync<UserProfile>(await GetAsync(IdentityRoutes.Me, result.AccessToken))).Id;
        }

        return new TestSession(userId, email, result.AccessToken!, cookie.Value);
    }

    /// <summary>Signs in a user made administrator in the database.</summary>
    public async Task<TestSession> SignInAdministratorAsync(string email = "admin@example.test")
    {
        await RegisterAsync(email);
        await WithDbAsync(async db =>
        {
            var user = await db.Set<Data.LyraUser>().SingleAsync(candidate => candidate.Email == email);
            user.IsAdministrator = true;
            return await db.SaveChangesAsync();
        });
        return await SignInAsync(email, register: false);
    }

    public static SetCookie? CookieOf(HttpResponseMessage response) =>
        response.Headers.TryGetValues("Set-Cookie", out var values)
            ? values.Select(SetCookie.Parse).FirstOrDefault(cookie => cookie.Name == "oe_identity_session")
            : null;

    public static async Task<T> ReadAsync<T>(HttpResponseMessage response)
    {
        Assert.True(response.IsSuccessStatusCode, $"Expected success, got {(int)response.StatusCode}: {await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)}");
        return (await response.Content.ReadFromJsonAsync<T>(Json, TestContext.Current.CancellationToken))!;
    }

    /// <summary>Asserts the status and the problem details code, and returns the problem title.</summary>
    public static async Task<string> AssertProblemAsync(HttpResponseMessage response, HttpStatusCode status, string code)
    {
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(status == response.StatusCode, $"Expected {(int)status}, got {(int)response.StatusCode}: {body}");
        using var document = JsonDocument.Parse(body);
        Assert.Equal(code, document.RootElement.GetProperty("code").GetString());
        return document.RootElement.GetProperty("title").GetString()!;
    }

    public async ValueTask DisposeAsync()
    {
        Client.Dispose();
        await App.StopAsync();
        await App.DisposeAsync();
        await connection.DisposeAsync();
    }
}
