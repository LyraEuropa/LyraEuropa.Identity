using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Net.Http.Headers;
using LyraEuropa.Identity;
using LyraEuropa.Identity.Contracts;
using LyraEuropa.Identity.Demo;
using LyraEuropa.Identity.DependencyInjection;
using LyraEuropa.Identity.Routing;

// Demo host: the identity API, a small notes API protected by permissions, and the WebAssembly client, on one origin.
// Modes come from configuration, for example: dotnet run -- --Demo:AuthorizationMode=Roles --Demo:Organizations=true
var builder = WebApplication.CreateBuilder(args);
var demo = builder.Configuration.GetSection("Demo");
var dataDirectory = Path.Combine(builder.Environment.ContentRootPath, "App_Data");
Directory.CreateDirectory(dataDirectory);

builder.Services.AddDataProtection().PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(dataDirectory, "keys")));
builder.Services.AddDbContext<DemoDbContext>(db => db.UseSqlite($"Data Source={Path.Combine(dataDirectory, "demo.db")}"));
builder.Services.AddSingleton<DemoOutbox>();
builder.Services.AddSingleton<IIdentityEmailSender>(services => services.GetRequiredService<DemoOutbox>());
builder.Services.AddLyraIdentity<DemoDbContext>(options =>
{
    // A demo key made at each start: access tokens do not survive a restart, sessions do (the browser renews its token from the
    // session cookie). A real host reads its key from a secret store.
    options.Jwt.SigningKey = demo["SigningKey"] ?? Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
    options.Email.PublicBaseUrl = demo["PublicBaseUrl"] ?? "http://localhost:5280";
    options.AuthorizationMode = Enum.Parse<IdentityAuthorizationMode>(demo["AuthorizationMode"] ?? nameof(IdentityAuthorizationMode.Roles));
    options.Organizations.Enabled = demo.GetValue("Organizations", true);
    options.Permissions.Declare(DemoPermissions.Read, DemoPermissions.Write);
    options.Impersonation.Enabled = demo.GetValue("Impersonation", true);
    options.BootstrapAdministrators.Add(demo["Administrator"] ?? "admin@demo.test");
});

var app = builder.Build();
await using (var scope = app.Services.CreateAsyncScope())
{
    await scope.ServiceProvider.GetRequiredService<DemoDbContext>().Database.EnsureCreatedAsync();
}

// Every answer says how long it may be kept: fingerprinted assets keep the header the static assets set, the page shell
// and the API answers are never stored, so a rebuilt client is never mixed with an old cached page.
app.Use((context, next) =>
{
    context.Response.OnStarting(() =>
    {
        var headers = context.Response.Headers;
        var isPage = headers.ContentType.ToString().StartsWith("text/html", StringComparison.OrdinalIgnoreCase);
        if (isPage || !headers.ContainsKey(HeaderNames.CacheControl))
        {
            headers.CacheControl = "no-store";
        }

        return Task.CompletedTask;
    });
    return next(context);
});

// After the header rule, so the 401 and 403 answers of authentication and authorization get it too.
app.UseAuthentication();
app.UseAuthorization();
app.MapStaticAssets();
app.MapLyraIdentity();
DemoEndpoints.Map(app);
app.MapFallbackToFile("index.html");
await app.RunAsync();
