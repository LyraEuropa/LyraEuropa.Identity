using Microsoft.EntityFrameworkCore;
using LyraEuropa.Identity.Data;

namespace LyraEuropa.Identity.Internal;

/// <summary>Single-use, expiring user tokens, stored as hashes.</summary>
internal sealed class UserTokenService(IdentityDb db, TimeProvider time)
{
    /// <summary>Adds a token; the caller saves the changes.</summary>
    public string Issue(Guid userId, IdentityTokenPurpose purpose, TimeSpan lifetime)
    {
        var token = SecureTokens.Create();
        var now = time.GetUtcNow().UtcDateTime;
        db.UserTokens.Add(new LyraUserToken
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            Purpose = purpose,
            TokenHash = SecureTokens.Hash(token),
            CreatedAt = now,
            ExpiresAt = now + lifetime,
        });
        return token;
    }

    public async Task<LyraUserToken?> FindValidAsync(string? token, IdentityTokenPurpose purpose, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            return null;
        }

        var hash = SecureTokens.Hash(token.Trim());
        var now = time.GetUtcNow().UtcDateTime;
        return await db.UserTokens.AsNoTracking()
            .FirstOrDefaultAsync(row => row.TokenHash == hash && row.Purpose == purpose && row.ConsumedAt == null && row.ExpiresAt > now, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>Marks the token used if nobody did it first; true when this call used it.</summary>
    public async Task<bool> TryConsumeAsync(Guid tokenId, CancellationToken cancellationToken)
    {
        DateTime? now = time.GetUtcNow().UtcDateTime;
        var consumed = await db.UserTokens.Where(row => row.Id == tokenId && row.ConsumedAt == null)
            .ExecuteUpdateAsync(setters => setters.SetProperty(row => row.ConsumedAt, now), cancellationToken).ConfigureAwait(false);
        return consumed == 1;
    }

    /// <summary>Finds and uses a valid token in one step; the user it was issued to, or null.</summary>
    public async Task<Guid?> ConsumeAsync(string? token, IdentityTokenPurpose purpose, CancellationToken cancellationToken)
    {
        var row = await FindValidAsync(token, purpose, cancellationToken).ConfigureAwait(false);
        return row is not null && await TryConsumeAsync(row.Id, cancellationToken).ConfigureAwait(false) ? row.UserId : null;
    }

    public Task ConsumeAllAsync(Guid userId, IdentityTokenPurpose purpose, CancellationToken cancellationToken)
    {
        DateTime? now = time.GetUtcNow().UtcDateTime;
        return db.UserTokens.Where(row => row.UserId == userId && row.Purpose == purpose && row.ConsumedAt == null)
            .ExecuteUpdateAsync(setters => setters.SetProperty(row => row.ConsumedAt, now), cancellationToken);
    }
}
