[assembly: AssemblyFixture(typeof(LyraEuropa.Identity.Blazor.Tests.TestAssemblySetup))]

namespace LyraEuropa.Identity.Blazor.Tests;

/// <summary>
/// The tests run the WebAssembly client in a test process, not in a browser. Set by an assembly fixture, created when the tests
/// start, rather than by a module initializer: a module initializer would load the client assembly before the coverage tool
/// instruments it, and its coverage would then be empty.
/// </summary>
public sealed class TestAssemblySetup
{
    public TestAssemblySetup() => IdentityClientPlatform.AllowOutsideBrowserForTests = true;
}
