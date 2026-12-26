using FaydHealth.Api.Modules.IdentityConsent.Models;

namespace FaydHealth.Api.Modules.IdentityConsent.Services;

public interface ITokenService
{
    IssuedToken CreateStaffToken(StaffUser user);
    IssuedToken CreateStaffRefreshToken(StaffUser user);
    Guid? ValidateStaffRefreshToken(string refreshToken);
    IssuedToken CreatePatientToken(Guid patientId, string fullName);
}

public sealed record IssuedToken(
    string AccessToken,
    DateTimeOffset ExpiresAt,
    string? RefreshToken = null,
    DateTimeOffset? RefreshTokenExpiresAt = null);
