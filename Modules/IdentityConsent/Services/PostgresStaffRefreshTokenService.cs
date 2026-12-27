using System.Security.Cryptography;
using System.Text;
using FaydHealth.Api.Configuration;
using FaydHealth.Api.Modules.IdentityConsent.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace FaydHealth.Api.Modules.IdentityConsent.Services;

/// <summary>
/// Opaque, single-use staff refresh tokens persisted in PostgreSQL. Rotation locks the
/// presented token row (SELECT ... FOR UPDATE) inside a transaction, marks it used and
/// issues a replacement in the same family. Reuse of an already-used token revokes the
/// family so a stolen or replayed token cannot extend a session.
/// </summary>
public sealed class PostgresStaffRefreshTokenService(
    IdentityDbContext db,
    IOptions<JwtOptions> options,
    TimeProvider timeProvider) : IStaffRefreshTokenService
{
    private readonly TimeSpan _lifetime = TimeSpan.FromDays(options.Value.RefreshTokenLifetimeDays);

    public async Task<IssuedRefreshToken> IssueAsync(
        Guid staffId,
        CancellationToken cancellationToken = default)
    {
        var now = timeProvider.GetUtcNow();
        var issued = CreateToken(staffId, Guid.NewGuid(), now);
        db.StaffRefreshTokens.Add(issued.Entity);
        await db.SaveChangesAsync(cancellationToken);
        return new IssuedRefreshToken(issued.RawToken, issued.Entity.ExpiresAt);
    }

    public async Task<StaffRefreshRotationResult> RotateAsync(
        string refreshToken,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(refreshToken))
        {
            return new StaffRefreshRotationResult(StaffRefreshRotationStatus.Invalid, null, null);
        }

        var tokenHash = HashToken(refreshToken);
        var now = timeProvider.GetUtcNow();

        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);
        // ToListAsync avoids EF composing a subquery around the FOR UPDATE clause.
        var rows = await db.StaffRefreshTokens
            .FromSqlInterpolated(
                $"SELECT * FROM identity.staff_refresh_tokens WHERE token_hash = {tokenHash} FOR UPDATE")
            .ToListAsync(cancellationToken);
        var existing = rows.SingleOrDefault();

        if (existing is null)
        {
            return new StaffRefreshRotationResult(StaffRefreshRotationStatus.Invalid, null, null);
        }

        if (existing.UsedAt is not null)
        {
            await RevokeFamilyAsync(existing.FamilyId, now, cancellationToken);
            await transaction.CommitAsync(cancellationToken);
            return new StaffRefreshRotationResult(StaffRefreshRotationStatus.Reused, existing.StaffUserId, null);
        }

        if (existing.RevokedAt is not null)
        {
            return new StaffRefreshRotationResult(StaffRefreshRotationStatus.Invalid, existing.StaffUserId, null);
        }

        if (existing.ExpiresAt <= now)
        {
            existing.RevokedAt = now;
            await db.SaveChangesAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);
            return new StaffRefreshRotationResult(StaffRefreshRotationStatus.Expired, existing.StaffUserId, null);
        }

        var replacement = CreateToken(existing.StaffUserId, existing.FamilyId, now);
        existing.UsedAt = now;
        db.StaffRefreshTokens.Add(replacement.Entity);
        await db.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);

        return new StaffRefreshRotationResult(
            StaffRefreshRotationStatus.Success,
            existing.StaffUserId,
            new IssuedRefreshToken(replacement.RawToken, replacement.Entity.ExpiresAt));
    }

    public async Task RevokeAllForStaffAsync(
        Guid staffId,
        CancellationToken cancellationToken = default)
    {
        var now = timeProvider.GetUtcNow();
        await db.StaffRefreshTokens
            .Where(token => token.StaffUserId == staffId && token.RevokedAt == null)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(token => token.RevokedAt, now),
                cancellationToken);
    }

    private async Task RevokeFamilyAsync(
        Guid familyId,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        await db.StaffRefreshTokens
            .Where(token => token.FamilyId == familyId && token.RevokedAt == null)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(token => token.RevokedAt, now),
                cancellationToken);
    }

    private (StaffRefreshToken Entity, string RawToken) CreateToken(
        Guid staffId,
        Guid familyId,
        DateTimeOffset now)
    {
        var rawToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var entity = new StaffRefreshToken
        {
            Id = Guid.NewGuid(),
            StaffUserId = staffId,
            FamilyId = familyId,
            TokenHash = HashToken(rawToken),
            CreatedAt = now,
            ExpiresAt = now.Add(_lifetime)
        };
        return (entity, rawToken);
    }

    private static string HashToken(string token) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
}
