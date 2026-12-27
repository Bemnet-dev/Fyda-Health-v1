namespace FaydHealth.Api.Modules.IdentityConsent.Services;

public interface IStaffRefreshTokenService
{
    Task<IssuedRefreshToken> IssueAsync(Guid staffId, CancellationToken cancellationToken = default);
    Task<StaffRefreshRotationResult> RotateAsync(string refreshToken, CancellationToken cancellationToken = default);
    Task RevokeAllForStaffAsync(Guid staffId, CancellationToken cancellationToken = default);
}

public sealed record IssuedRefreshToken(string Token, DateTimeOffset ExpiresAt);

public enum StaffRefreshRotationStatus
{
    Success,
    Invalid,
    Expired,
    Reused
}

public sealed record StaffRefreshRotationResult(
    StaffRefreshRotationStatus Status,
    Guid? StaffId,
    IssuedRefreshToken? RefreshToken);
