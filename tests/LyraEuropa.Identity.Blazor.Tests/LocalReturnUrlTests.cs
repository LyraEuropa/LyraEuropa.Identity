namespace LyraEuropa.Identity.Blazor.Tests;

public sealed class LocalReturnUrlTests
{
    [Theory]
    [InlineData("/projects/42?tab=files", "/projects/42?tab=files")]
    [InlineData("/", "/")]
    [InlineData(null, "/home")]
    [InlineData("", "/home")]
    [InlineData("https://evil.example/", "/home")]
    [InlineData("//evil.example/", "/home")]
    [InlineData("/\\evil.example/", "/home")]
    [InlineData("javascript:alert(1)", "/home")]
    [InlineData("projects", "/home")]
    [InlineData("/projects\n//evil", "/home")]
    public void Keeps_only_local_paths(string? returnUrl, string expected) =>
        Assert.Equal(expected, LocalReturnUrl.OrFallback(returnUrl, "/home"));
}
