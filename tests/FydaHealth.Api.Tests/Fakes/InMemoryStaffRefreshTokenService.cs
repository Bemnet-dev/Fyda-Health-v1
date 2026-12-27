using System.Security.Cryptography;

namespace FaydHealth.Api.Modules.IdentityConsent.Services;

public sealed class InMemoryStaffRefreshTokenService(
    TimeProvider timeProvider,
    TimeSpan? lifetime = null) : IStaffRefreshTokenService
{
    private static readonly TimeSpan DefaultLifetime = TimeSpan.FromDays(7);
    private readonly TimeSpan _lifetime = lifetime ?? DefaultLifetime;
    private readonly Dictionary<string, TokenRecord> _tokens = new(StringComparer.Ordinal);
    private readonly object _sync = new();

    public IReadOnlyCollection<TokenRecord> Tokens
    {
        get
        {
            lock (_sync)
            {
                return _tokens.Values.ToArray();
            }
        }
    }

    public Task<IssuedRefreshToken> IssueAsync(Guid staffId, CancellationToken cancellationToken = default)
    {
        lock (_sync)
        {
            var issued = Create(staffId, Guid.NewGuid(), timeProvider.GetUtcNow());
            _tokens[issued.RawToken] = issued.Record;
            return Task.FromResult(new IssuedRefreshToken(issued.RawToken, issued.Record.ExpiresAt));
        }
    }

    public Task<StaffRefreshRotationResult> RotateAsync(
        string refreshToken,
        CancellationToken cancellationToken = default)
    {
        lock (_sync)
        {
            if (string.IsNullOrWhiteSpace(refreshToken) || !_tokens.TryGetValue(refreshToken, out var existing))
            {
                return Task.FromResult(new StaffRefreshRotationResult(StaffRefreshRotationStatus.Invalid, null, null));
            }

            var now = timeProvider.GetUtcNow();
            if (existing.UsedAt is not null)
            {
                foreach (var token in _tokens.Values.Where(token => token.FamilyId == existing.FamilyId))
                {
                    token.RevokedAt ??= now;
                }

                return Task.FromResult(new StaffRefreshRotationResult(
                    StaffRefreshRotationStatus.Reused,
                    existing.StaffUserId,
                    null));
            }

            if (existing.RevokedAt is not null)
            {
                return Task.FromResult(new StaffRefreshRotationResult(
                    StaffRefreshRotationStatus.Invalid,
                    existing.StaffUserId,
                    null));
            }

            if (existing.ExpiresAt <= now)
            {
                existing.RevokedAt = now;
                return Task.FromResult(new StaffRefreshRotationResult(
                    StaffRefreshRotationStatus.Expired,
                    existing.StaffUserId,
                    null));
            }

            existing.UsedAt = now;
            var replacement = Create(existing.StaffUserId, existing.FamilyId, now);
            _tokens[replacement.RawToken] = replacement.Record;
            return Task.FromResult(new StaffRefreshRotationResult(
                StaffRefreshRotationStatus.Success,
                existing.StaffUserId,
                new IssuedRefreshToken(replacement.RawToken, replacement.Record.ExpiresAt)));
        }
    }

    public Task RevokeAllForStaffAsync(Guid staffId, CancellationToken cancellationToken = default)
    {
        lock (_sync)
        {
            var now = timeProvider.GetUtcNow();
            foreach (var token in _tokens.Values.Where(token => token.StaffUserId == staffId))
            {
                token.RevokedAt ??= now;
            }

            return Task.CompletedTask;
        }
    }

    private (string RawToken, TokenRecord Record) Create(Guid staffId, Guid familyId, DateTimeOffset now)
    {
        var rawToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var record = new TokenRecord(Guid.NewGuid(), staffId, familyId, now, now.Add(_lifetime));
        return (rawToken, record);
    }

    public sealed class TokenRecord(
        Guid id,
        Guid staffUserId,
        Guid familyId,
        DateTimeOffset createdAt,
        DateTimeOffset expiresAt)
    {
        public Guid Id { get; } = id;
        public Guid StaffUserId { get; } = staffUserId;
        public Guid FamilyId { get; } = familyId;
        public DateTimeOffset CreatedAt { get; } = createdAt;
        public DateTimeOffset ExpiresAt { get; } = expiresAt;
        public DateTimeOffset? UsedAt { get; set; }
        public DateTimeOffset? RevokedAt { get; set; }
    }
}
