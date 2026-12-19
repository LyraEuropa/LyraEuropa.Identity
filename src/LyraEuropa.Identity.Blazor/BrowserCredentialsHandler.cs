using Microsoft.AspNetCore.Components.WebAssembly.Http;

namespace LyraEuropa.Identity.Blazor;

/// <summary>Lets the browser send and store the session cookie, also when the API is on another origin.</summary>
internal sealed class BrowserCredentialsHandler : DelegatingHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        request.SetBrowserRequestCredentials(BrowserRequestCredentials.Include);
        return base.SendAsync(request, cancellationToken);
    }
}
