using FaydHealth.Api.Modules.IdentityConsent.Models;

namespace FaydHealth.Api.Modules.IdentityConsent.Services;

public interface ITokenService
{
    IssuedToken CreateStaffToken(
        StaffUser user,
        string facilityName,
        string facilityType);

    IssuedToken CreateStaffToken(
        StaffUser user,
        DateTimeOffset issuedAt,
        string facilityName,
        string facilityType);

    IssuedToken CreatePatientToken(Guid patientId, string fullName);
}

public sealed record IssuedToken(
    string AccessToken,
    DateTimeOffset ExpiresAt);
