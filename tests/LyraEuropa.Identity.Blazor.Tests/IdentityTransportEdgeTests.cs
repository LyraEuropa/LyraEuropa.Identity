using System.Text;

namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class IdentityTransportEdgeTests
{
    private static readonly string Token = TestTokens.For("6f1c", "Ada", "ada@example.test");

    [Fact]
    public async Task A_call_without_a_value_to_an_unreachable_server_gives_the_unreachable_code_instead_of_throwing()
    {
        var server = new FakeIdentityServer((_, _) => throw new HttpRequestException("connection refused"));
        using var harness = new ClientHarness(server);

        var result = await Api(harness).ForgotPasswordAsync(new ForgotPasswordRequest("ada@example.test"), TestContext.Current.CancellationToken);

        Assert.False(result.Succeeded);
        Assert.Equal(IdentityCallResult.Unreachable, result.ErrorCode);
        Assert.Equal((HttpStatusCode)0, result.Status);
        Assert.Equal("/api/identity/password/forgot", Assert.Single(server.Requests).Path);
    }

    [Theory]
    [InlineData("application/problem+json", """{"status":400}""")]
    [InlineData("application/problem+json", """{"code":42}""")]
    [InlineData("application/problem+json", """["invalid_credentials"]""")]
    [InlineData("application/json", "\"invalid_credentials\"")]
    [InlineData("application/problem+json", "{not json")]
    [InlineData("application/json", "")]
    public async Task An_error_body_without_a_readable_code_gives_the_status_code(string mediaType, string body)
    {
        var server = new FakeIdentityServer((_, _) => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = new StringContent(body, Encoding.UTF8, mediaType) }));
        using var harness = new ClientHarness(server);

        var withoutValue = await Api(harness).ForgotPasswordAsync(new ForgotPasswordRequest("ada@example.test"), TestContext.Current.CancellationToken);
        var withValue = await Api(harness).LoginAsync(new LoginRequest("ada@example.test", "wrong"), TestContext.Current.CancellationToken);

        Assert.Equal("http_400", withoutValue.ErrorCode);
        Assert.Equal("http_400", withValue.ErrorCode);
        Assert.Null(withValue.Value);
        Assert.False(harness.Session.HasAccessToken);
    }

    [Fact]
    public async Task A_code_in_a_plain_json_error_is_read()
    {
        var server = new FakeIdentityServer((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.Conflict)
        {
            Content = new StringContent("""{"code":"email_taken"}""", Encoding.UTF8, "application/json"),
        }));
        using var harness = new ClientHarness(server);

        var result = await Api(harness).RegisterAsync(new RegisterRequest("ada@example.test", "correct horse battery", "Ada"), TestContext.Current.CancellationToken);

        Assert.Equal("email_taken", result.ErrorCode);
        Assert.Equal(HttpStatusCode.Conflict, result.Status);
    }

    [Fact]
    public async Task Resending_the_confirmation_posts_the_address_without_the_session_guard()
    {
        using var harness = ClientHarness.Replying(HttpStatusCode.NoContent);
        var server = harness.Server;

        var result = await Api(harness).ResendConfirmationAsync(new ResendConfirmationRequest("ada@example.test"), TestContext.Current.CancellationToken);

        Assert.True(result.Succeeded);
        var request = Assert.Single(server.Requests);
        Assert.Equal(HttpMethod.Post, request.Method);
        Assert.Equal("/api/identity/email/resend", request.Path);
        Assert.Null(request.SessionGuard);
        Assert.Null(request.Bearer);
        Assert.Contains("ada@example.test", request.Body, StringComparison.Ordinal);
    }

    public static TheoryData<string?, bool, bool> IncompleteSignIns => new()
    {
        { null, true, false },
        { Token, false, false },
        { null, false, true },
    };

    [Theory]
    [MemberData(nameof(IncompleteSignIns))]
    public async Task A_sign_in_answer_without_a_token_and_its_expiry_does_not_open_the_session(string? token, bool withExpiry, bool twoFactorStep)
    {
        ClientHarness harness = null!;
        var server = new FakeIdentityServer((_, _) => Task.FromResult(FakeIdentityServer.Json(
            new LoginResult(token, withExpiry ? harness.Clock.GetUtcNow().AddMinutes(15) : null, false, null))));
        harness = new ClientHarness(server);
        using (harness)
        {
            var api = Api(harness);
            var result = twoFactorStep
                ? await api.LoginTwoFactorAsync(new TwoFactorLoginRequest("step", "123456"), TestContext.Current.CancellationToken)
                : await api.LoginAsync(new LoginRequest("ada@example.test", "correct horse"), TestContext.Current.CancellationToken);

            Assert.True(result.Succeeded);
            Assert.False(harness.Session.HasAccessToken);
        }
    }

    private static IdentityApiClient Api(ClientHarness harness) =>
        harness.NewApiClient();
}
