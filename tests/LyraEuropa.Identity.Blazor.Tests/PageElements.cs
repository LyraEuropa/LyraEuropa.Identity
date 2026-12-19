using AngleSharp.Dom;
using Bunit;

namespace LyraEuropa.Identity.Blazor.Tests;

/// <summary>Finders the table pages share: a row by the text of its first cell, a button by its text.</summary>
internal static class PageElements
{
    internal static IElement Row<TComponent>(IRenderedComponent<TComponent> page, string name)
        where TComponent : Microsoft.AspNetCore.Components.IComponent =>
        page.FindAll("tbody tr").Single(row => row.Children[0].TextContent == name);

    internal static IElement Button(IElement scope, string text) =>
        scope.QuerySelectorAll("button").Single(button => button.TextContent == text);

    /// <summary>Waits until the alert of the page reads exactly the given message.</summary>
    internal static void AssertAlert<TComponent>(IRenderedComponent<TComponent> page, string message)
        where TComponent : Microsoft.AspNetCore.Components.IComponent =>
        page.WaitForAssertion(() => Assert.Equal(message, page.Find("[role=alert]").TextContent));

    /// <summary>Asserts a form field holds no value (a cleared field renders without a value attribute).</summary>
    internal static void AssertEmptyField<TComponent>(IRenderedComponent<TComponent> page, string selector)
        where TComponent : Microsoft.AspNetCore.Components.IComponent =>
        Assert.Equal(string.Empty, page.Find(selector).GetAttribute("value") ?? string.Empty);

    /// <summary>Types the e-mail address and the password of the sign-in or registration form and submits it.</summary>
    internal static void SubmitPassword<TComponent>(IRenderedComponent<TComponent> page, string password)
        where TComponent : Microsoft.AspNetCore.Components.IComponent
    {
        page.Find("#oe-identity-email").Change("ada@example.test");
        page.Find("#oe-identity-password").Change(password);
        page.Find("form").Submit();
    }

    /// <summary>A wrong code leaves the visitor on the code step with an empty code field, never back on the password step.</summary>
    internal static void AssertStaysOnCodeStep(IRenderedComponent<Login> page)
    {
        AssertAlert(page, "Wrong or expired code.");
        AssertEmptyField(page, "#oe-identity-code");
        Assert.Empty(page.FindAll("#oe-identity-password"));
    }

    /// <summary>Waits for the second step of the sign-in, types the code and submits it.</summary>
    internal static void SubmitCode(IRenderedComponent<Login> page, string code)
    {
        page.WaitForElement("#oe-identity-code").Change(code);
        page.Find("form").Submit();
    }
}
