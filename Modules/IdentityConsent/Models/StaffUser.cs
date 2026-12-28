namespace FaydHealth.Api.Modules.IdentityConsent.Models;

public sealed class StaffUser
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public required string FullName { get; set; }
    public required string PhoneNumber { get; set; }
    /// <summary>Digits-only copy of PhoneNumber, used for indexed exact lookups.</summary>
    public string NormalizedPhone { get; set; } = string.Empty;
    public required string PasswordHash { get; set; }
    /// <summary>
    /// Roles held at <see cref="FacilityId"/>. Roles are facility-scoped and must never be
    /// merged with assignments from another facility.
    /// </summary>
    public List<string> Roles { get; set; } = [];
    public required Guid FacilityId { get; set; }
    public bool IsActive { get; set; } = true;
}
