using System.Text;

namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>Posts a JSON body written by hand (a literal null, a missing member) to an anonymous route.</summary>
public static class AnonymousJsonRequests
{
    public static Task<HttpResponseMessage> PostJsonAsync(this IdentityTestHost host, string path, string json) =>
        host.Client.PostAsync(
            $"{IdentityTestHost.Prefix}/{path}", new StringContent(json, Encoding.UTF8, "application/json"), TestContext.Current.CancellationToken);
}
