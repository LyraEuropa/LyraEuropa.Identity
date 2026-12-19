using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace LyraEuropa.Identity.Internal;

/// <summary>Turns identity errors and outcomes into HTTP answers (problem details with the <c>code</c> extension).</summary>
internal static class ProblemResults
{
    public const string CodeExtension = "code";

    public static IResult From(IdentityError error)
    {
        var problem = new ProblemDetails { Status = error.Status, Title = error.Title };
        problem.Extensions[CodeExtension] = error.Code;
        return Results.Problem(problem);
    }

    public static IResult From(IdentityError? error, Func<IResult> onSuccess) => error is null ? onSuccess() : From(error);

    public static IResult From<T>(Outcome<T> outcome, Func<T, IResult> onSuccess) =>
        outcome.Error is null ? onSuccess(outcome.Value!) : From(outcome.Error);

    public static Task WriteAsync(HttpContext context, IdentityError error) => From(error).ExecuteAsync(context);
}
