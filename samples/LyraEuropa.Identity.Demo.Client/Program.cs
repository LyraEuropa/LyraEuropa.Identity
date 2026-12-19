using Microsoft.AspNetCore.Components.Web;
using Microsoft.AspNetCore.Components.WebAssembly.Hosting;
using LyraEuropa.Identity.Blazor;
using LyraEuropa.Identity.Demo.Client;

var builder = WebAssemblyHostBuilder.CreateDefault(args);
builder.RootComponents.Add<App>("#app");
builder.RootComponents.Add<HeadOutlet>("head::after");

// The demo host serves the API and this client from the same origin.
builder.Services.AddLyraIdentityClient(options => options.ApiBaseAddress = new Uri(builder.HostEnvironment.BaseAddress));
builder.Services.AddHttpClient("Demo", client => client.BaseAddress = new Uri(builder.HostEnvironment.BaseAddress)).AddLyraIdentityBearer();

await builder.Build().RunAsync();
