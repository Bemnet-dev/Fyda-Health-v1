namespace FaydHealth.Api.Modules.IdentityConsent.Models;

/// <summary>
/// Persisted, single-use staff refresh token. Only the SHA-256 hash of the opaque token
/// is stored; rotation keeps the same FamilyId so replay of a used token can revoke the
/// whole session family.
/// </summary>
public sealed class StaffRefreshToken
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid StaffUserId { get; set; }
    public Guid FamilyId { get; set; }
    public string TokenHash { get; set; } = string.Empty;
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? UsedAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
}
