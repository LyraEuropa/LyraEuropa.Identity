using System.Net.Http.Headers;
using System.Text;

namespace LyraEuropa.Identity.Tests.Infrastructure;

/// <summary>Sends a JSON body written by hand (a literal null, a missing member), which the typed records cannot express.</summary>
public static class RawJsonRequests
{
    public static Task<HttpResponseMessage> SendJsonAsync(
        this IdentityTestHost host, HttpMethod method, string path, string json, string accessToken, Guid? organization = null)
    {
        var request = new HttpRequestMessage(method, path.StartsWith('/') ? path : $"{IdentityTestHost.Prefix}/{path}")
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        if (organization is not null)
        {
            request.Headers.Add(IdentityRoutes.OrganizationHeader, organization.Value.ToString());
        }

        return host.Client.SendAsync(request, TestContext.Current.CancellationToken);
    }
}
