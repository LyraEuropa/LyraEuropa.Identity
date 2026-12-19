using Microsoft.Extensions.Options;
using LyraEuropa.Identity.Contracts;

namespace LyraEuropa.Identity.Blazor;

/// <summary>Typed client of the identity API. Sign-in and sign-out also update <see cref="IdentitySession"/>.</summary>
public sealed class IdentityApiClient
{
    private readonly IdentityTransport _transport;
    private readonly IdentitySession _session;

    /// <summary>Creates the client.</summary>
    /// <param name="httpClientFactory">Factory of the identity HTTP clients.</param>
    /// <param name="session">The session.</param>
    /// <param name="options">Client settings.</param>
    public IdentityApiClient(IHttpClientFactory httpClientFactory, IdentitySession session, IOptions<LyraIdentityClientOptions> options)
    {
        _transport = new IdentityTransport(httpClientFactory, options);
        _session = session;
    }

    /// <summary>What the server offers.</summary>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult<IdentityFeatures>> GetFeaturesAsync(CancellationToken cancellationToken = default) =>
        SendAsync<IdentityFeatures>(IdentityHttpClients.Session, HttpMethod.Get, IdentityRoutes.Features, null, cancellationToken);

    /// <summary>Creates an account.</summary>
    /// <param name="request">The account.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult> RegisterAsync(RegisterRequest request, CancellationToken cancellationToken = default) =>
        SendAsync(IdentityHttpClients.Session, HttpMethod.Post, IdentityRoutes.Register, request, cancellationToken);

    /// <summary>Checks the password; on success either opens the session or asks for the authenticator code.</summary>
    /// <param name="request">E-mail address and password.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<IdentityCallResult<LoginResult>> LoginAsync(LoginRequest request, CancellationToken cancellationToken = default)
    {
        var result = await SendAsync<LoginResult>(IdentityHttpClients.Session, HttpMethod.Post, IdentityRoutes.Login, request, cancellationToken).ConfigureAwait(false);
        OpenSession(result.Value);
        return result;
    }

    /// <summary>Completes a sign-in with an authenticator or recovery code and opens the session.</summary>
    /// <param name="request">Token of the password step and the code.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<IdentityCallResult<LoginResult>> LoginTwoFactorAsync(TwoFactorLoginRequest request, CancellationToken cancellationToken = default)
    {
        var result = await SendAsync<LoginResult>(IdentityHttpClients.Session, HttpMethod.Post, IdentityRoutes.LoginTwoFactor, request, cancellationToken).ConfigureAwait(false);
        OpenSession(result.Value);
        return result;
    }

    /// <summary>Closes the session on the server and forgets the access token, whatever the server answers.</summary>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<IdentityCallResult> LogoutAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            return await SendAsync(IdentityHttpClients.Session, HttpMethod.Post, IdentityRoutes.Logout, null, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _session.SignedOut();
        }
    }

    /// <summary>Asks for a password reset link.</summary>
    /// <param name="request">E-mail address.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult> ForgotPasswordAsync(ForgotPasswordRequest request, CancellationToken cancellationToken = default) =>
        SendAsync(IdentityHttpClients.Session, HttpMethod.Post, IdentityRoutes.ForgotPassword, request, cancellationToken);

    /// <summary>Sets a new password with the token of a reset link.</summary>
    /// <param name="request">Token and new password.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult> ResetPasswordAsync(ResetPasswordRequest request, CancellationToken cancellationToken = default) =>
        SendAsync(IdentityHttpClients.Session, HttpMethod.Post, IdentityRoutes.ResetPassword, request, cancellationToken);

    /// <summary>Confirms an e-mail address with the token of a confirmation link.</summary>
    /// <param name="request">Token.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult> ConfirmEmailAsync(ConfirmEmailRequest request, CancellationToken cancellationToken = default) =>
        SendAsync(IdentityHttpClients.Session, HttpMethod.Post, IdentityRoutes.ConfirmEmail, request, cancellationToken);

    /// <summary>Asks for a new confirmation link.</summary>
    /// <param name="request">E-mail address.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult> ResendConfirmationAsync(ResendConfirmationRequest request, CancellationToken cancellationToken = default) =>
        SendAsync(IdentityHttpClients.Session, HttpMethod.Post, IdentityRoutes.ResendConfirmation, request, cancellationToken);

    /// <summary>The signed-in user.</summary>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult<UserProfile>> GetMeAsync(CancellationToken cancellationToken = default) =>
        SendAsync<UserProfile>(IdentityHttpClients.Authorized, HttpMethod.Get, IdentityRoutes.Me, null, cancellationToken);

    /// <summary>Changes the display name.</summary>
    /// <param name="request">New display name.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult> UpdateProfileAsync(UpdateProfileRequest request, CancellationToken cancellationToken = default) =>
        SendAsync(IdentityHttpClients.Authorized, HttpMethod.Put, IdentityRoutes.Me, request, cancellationToken);

    /// <summary>Changes the password.</summary>
    /// <param name="request">Current and new password.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult> ChangePasswordAsync(ChangePasswordRequest request, CancellationToken cancellationToken = default) =>
        SendAsync(IdentityHttpClients.Authorized, HttpMethod.Post, IdentityRoutes.ChangePassword, request, cancellationToken);

    /// <summary>Starts the authenticator set-up.</summary>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult<TwoFactorSetupResponse>> SetupTwoFactorAsync(CancellationToken cancellationToken = default) =>
        SendAsync<TwoFactorSetupResponse>(IdentityHttpClients.Authorized, HttpMethod.Post, IdentityRoutes.TwoFactorSetup, null, cancellationToken);

    /// <summary>Turns the authenticator on and answers the recovery codes.</summary>
    /// <param name="request">First authenticator code.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult<RecoveryCodesResponse>> EnableTwoFactorAsync(TwoFactorEnableRequest request, CancellationToken cancellationToken = default) =>
        SendAsync<RecoveryCodesResponse>(IdentityHttpClients.Authorized, HttpMethod.Post, IdentityRoutes.TwoFactorEnable, request, cancellationToken);

    /// <summary>Turns the authenticator off.</summary>
    /// <param name="request">Current password.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IdentityCallResult> DisableTwoFactorAsync(TwoFactorDisableRequest request, CancellationToken cancellationToken = default) =>
        SendAsync(IdentityHttpClients.Authorized, HttpMethod.Post, IdentityRoutes.TwoFactorDisable, request, cancellationToken);

    private void OpenSession(LoginResult? result)
    {
        if (result is { RequiresTwoFactor: false, AccessToken: { } token, AccessTokenExpiresAt: { } expiresAt })
        {
            _session.SignedIn(token, expiresAt);
        }
    }

    private Task<IdentityCallResult> SendAsync(string clientName, HttpMethod method, string route, object? body, CancellationToken cancellationToken) =>
        _transport.SendAsync(clientName, method, route, body, cancellationToken);

    private Task<IdentityCallResult<T>> SendAsync<T>(string clientName, HttpMethod method, string route, object? body, CancellationToken cancellationToken) =>
        _transport.SendAsync<T>(clientName, method, route, body, cancellationToken);
}
