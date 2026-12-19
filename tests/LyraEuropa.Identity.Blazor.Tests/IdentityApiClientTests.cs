using Microsoft.AspNetCore.Components.Authorization;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class IdentityApiClientTests
{
    private static readonly string Token = TestTokens.For("6f1c", "Ada", "ada@example.test", administrator: true);

    [Fact]
    public async Task Login_opens_the_session_and_the_authentication_state_reads_the_claims()
    {
        ClientHarness harness = null!;
        var server = new FakeIdentityServer((_, _) => Task.FromResult(
            FakeIdentityServer.Json(new LoginResult(Token, harness.Clock.GetUtcNow().AddMinutes(15), false, null))));
        harness = new ClientHarness(server);
        using (harness)
        {
            using var scope = harness.Services.CreateScope();
            var api = scope.ServiceProvider.GetRequiredService<IdentityApiClient>();

            var result = await api.LoginAsync(new LoginRequest("ada@example.test", "correct horse"), TestContext.Current.CancellationToken);
            var state = await scope.ServiceProvider.GetRequiredService<AuthenticationStateProvider>().GetAuthenticationStateAsync();

            Assert.True(result.Succeeded);
            Assert.True(state.User.Identity?.IsAuthenticated);
            Assert.Equal("Ada", state.User.Identity?.Name);
            Assert.Equal("6f1c", state.User.FindFirst(IdentityClaimTypes.UserId)?.Value);
            Assert.Equal("true", state.User.FindFirst(IdentityClaimTypes.Administrator)?.Value);
            Assert.True(state.User.IsInRole("writer"));
            Assert.Equal(1, server.CountFor("/login"));
            server.AssertRefreshes(0);
        }
    }

    [Fact]
    public async Task A_two_factor_answer_does_not_open_the_session()
    {
        var server = new FakeIdentityServer((_, _) => Task.FromResult(FakeIdentityServer.Json(new LoginResult(null, null, true, "step"))));
        using var harness = new ClientHarness(server);
        var api = harness.NewApiClient();

        var result = await api.LoginAsync(new LoginRequest("ada@example.test", "correct horse"), TestContext.Current.CancellationToken);

        Assert.True(result.Value?.RequiresTwoFactor);
        Assert.Equal("step", result.Value?.TwoFactorToken);
        Assert.False(harness.Session.HasAccessToken);
    }

    [Fact]
    public async Task An_error_answer_carries_the_problem_code()
    {
        var server = new FakeIdentityServer((_, _) => Task.FromResult(FakeIdentityServer.Problem(HttpStatusCode.BadRequest, IdentityErrorCodes.InvalidCredentials)));
        using var harness = new ClientHarness(server);
        var api = harness.NewApiClient();

        var result = await api.LoginAsync(new LoginRequest("ada@example.test", "wrong"), TestContext.Current.CancellationToken);

        Assert.False(result.Succeeded);
        Assert.Equal(IdentityErrorCodes.InvalidCredentials, result.ErrorCode);
        Assert.Equal(HttpStatusCode.BadRequest, result.Status);
        Assert.Null(result.Value);
    }

    [Fact]
    public async Task An_error_without_problem_body_gives_the_status_code()
    {
        using var harness = ClientHarness.Replying(HttpStatusCode.TooManyRequests);
        var server = harness.Server;
        var api = harness.NewApiClient();

        var result = await api.ForgotPasswordAsync(new ForgotPasswordRequest("ada@example.test"), TestContext.Current.CancellationToken);

        Assert.Equal("http_429", result.ErrorCode);
    }

    [Fact]
    public async Task Logout_calls_the_session_route_with_the_guard_and_forgets_the_token_even_when_the_server_fails()
    {
        using var harness = ClientHarness.Replying(HttpStatusCode.InternalServerError);
        var server = harness.Server;
        harness.SignIn(Token);
        var api = harness.NewApiClient();

        var result = await api.LogoutAsync(TestContext.Current.CancellationToken);

        Assert.False(result.Succeeded);
        Assert.False(harness.Session.HasAccessToken);
        var request = Assert.Single(server.Requests);
        Assert.Equal("/api/identity/session/logout", request.Path);
        Assert.Equal("1", request.SessionGuard);
    }
}
