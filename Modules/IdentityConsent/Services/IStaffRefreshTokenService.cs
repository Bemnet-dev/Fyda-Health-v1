namespace FaydHealth.Api.Modules.IdentityConsent.Services;

public interface IStaffRefreshTokenService
{
    Task<IssuedRefreshToken> IssueAsync(
        Guid staffId,
        string roleSnapshot,
        Guid facilityIdSnapshot,
        string facilityNameSnapshot,
        string facilityTypeSnapshot,
        CancellationToken cancellationToken = default);

    Task<StaffRefreshRotationResult> RotateAsync(string refreshToken, CancellationToken cancellationToken = default);

    Task<RevokedRefreshSession?> RevokeSessionAsync(string refreshToken, CancellationToken cancellationToken = default);

    Task RevokeAllForStaffAsync(Guid staffId, CancellationToken cancellationToken = default);
}

public sealed record IssuedRefreshToken(
    string Token,
    DateTimeOffset ExpiresAt,
    DateTimeOffset IssuedAt);

public sealed record RevokedRefreshSession(
    Guid StaffUserId,
    string RoleSnapshot,
    Guid FacilityIdSnapshot);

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
    IssuedRefreshToken? RefreshToken,
    string? RoleSnapshot = null,
    Guid? FacilityIdSnapshot = null,
    bool IsGraceReplay = false,
    string? FacilityNameSnapshot = null,
    string? FacilityTypeSnapshot = null);
