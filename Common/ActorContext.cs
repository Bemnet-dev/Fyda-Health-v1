using Microsoft.AspNetCore.Http;

namespace FydaHealth.Api.Common;

public enum ConsentState
{
    Unknown,
    Granted,
    Denied
}

/// <summary>
/// Who is calling, resolved per-request (JWT claims first, then the dev headers
/// X-Actor-Id / X-Role / X-Facility-Id / X-Consent / X-Otp-Verified, then identity
/// fields in the request body). Dev 1 (identity/consent) and Dev 2 (staff/facilities)
/// are not merged on this branch, so there is no token issuer to validate against yet:
/// supplying no role/consent information at all is treated as the legacy dev mode and
/// is audited; an explicitly wrong role, explicit consent refusal, or a consent record
/// in the store that is not active for the target facility always fails closed (403).
/// Authorization:FailClosed defaults to true in appsettings.json; Development overrides
/// it to false for local fake-header development. Unknown role/consent/OTP is then a denial.
/// </summary>
public sealed record ActorContext(string ActorId, string Role, string FacilityId, ConsentState Consent, bool? OtpVerified)
{
    public static readonly ActorContext Legacy = new("", "", "", ConsentState.Unknown, null);

    /// <summary>All normalized roles carried by the caller at the selected facility.</summary>
    public IReadOnlyList<string> Roles { get; init; } = [];

    public IReadOnlyList<string> NormalizedRoles
    {
        get
        {
            var source = Roles.Count > 0
                ? Roles
                : (Role ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            var normalized = new List<string>();
            foreach (var role in source)
            {
                var value = NormalizeRole(role);
                if (value.Length > 0 && !normalized.Contains(value, StringComparer.Ordinal))
                    normalized.Add(value);
            }
            return normalized;
        }
    }

    public bool HasIdentityInfo => !string.IsNullOrWhiteSpace(ActorId) || !string.IsNullOrWhiteSpace(Role)
        || Roles.Count > 0 || !string.IsNullOrWhiteSpace(FacilityId)
        || Consent != ConsentState.Unknown || OtpVerified.HasValue;

    public string NormalizedRole => NormalizedRoles.FirstOrDefault() ?? "";

    public bool IsRole(params string[] roles) =>
        roles.Any(role => NormalizedRoles.Contains(NormalizeRole(role), StringComparer.Ordinal));

    public static string NormalizeRole(string? role)
    {
        var value = new string((role ?? "").Where(char.IsLetterOrDigit).ToArray()).ToLowerInvariant();
        return value switch
        {
            "doctor" or "physician" => "Doctor",
            "nurse" => "Nurse",
            "labtechnician" or "laboratorytechnician" or "labtech" => "LabTechnician",
            "admin" or "superadmin" or "superadministrator" => "Admin",
            "pharmacist" => "Pharmacist",
            "patient" => "Patient",
            "systemintegration" or "system" or "integration" => "SystemIntegration",
            "facilityadmin" => "FacilityAdmin",
            "verificationofficer" => "VerificationOfficer",
            "auditor" => "Auditor",
            "" => "",
            _ => role!.Trim()
        };
    }

    public static ActorContext FromHttp(HttpContext http, params string?[] bodyIds)
    {
        string? Claim(params string[] types) => types.Select(t => http.User.FindFirst(t)?.Value).FirstOrDefault(v => !string.IsNullOrWhiteSpace(v));
        string? Header(params string[] names) => names.Select(n => http.Request.Headers[n].FirstOrDefault()).FirstOrDefault(v => !string.IsNullOrWhiteSpace(v));

        var actorId = Claim("sub", System.Security.Claims.ClaimTypes.NameIdentifier)
            ?? Header("X-Actor-Id", "X-User-Id", "X-Staff-Id", "X-Doctor-Id", "X-Nurse-Id", "X-Technician-Id")
            ?? bodyIds.FirstOrDefault(v => !string.IsNullOrWhiteSpace(v)) ?? "";
        var roleValues = http.User.FindAll(System.Security.Claims.ClaimTypes.Role)
            .Concat(http.User.FindAll("role"))
            .Select(claim => claim.Value)
            .ToList();
        if (roleValues.Count == 0)
        {
            var header = Header("X-Role", "X-Roles");
            if (!string.IsNullOrWhiteSpace(header))
                roleValues.Add(header);
        }
        var roles = roleValues
            .SelectMany(value => value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .Select(NormalizeRole)
            .Where(value => value.Length > 0)
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        var role = roles.FirstOrDefault() ?? "";
        var facilityId = Claim("facility_id", "facilityId", "facility")
            ?? Header("X-Facility-Id", "X-Facility") ?? "";

        var consentRaw = Header("X-Consent", "X-Consent-Granted", "X-Has-Consent", "X-Patient-Consent");
        var consent = consentRaw is null ? ConsentState.Unknown : ParseBool(consentRaw) switch
        {
            true => ConsentState.Granted,
            false => ConsentState.Denied,
            _ => ConsentState.Unknown
        };

        var otpRaw = Header("X-Otp-Verified", "X-OTP-Verified");
        bool? otp = otpRaw is null ? null : ParseBool(otpRaw);

        return new ActorContext(actorId.Trim(), role.Trim(), facilityId.Trim(), consent, otp)
        {
            Roles = roles
        };
    }

    public static bool? ParseBool(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        "true" or "1" or "yes" or "granted" or "active" or "verified" => true,
        "false" or "0" or "no" or "denied" or "revoked" or "inactive" => false,
        _ => null
    };

    // An explicit refusal in the body wins over a header grant: on conflict, fail closed.
    public ActorContext WithConsent(bool? granted) => granted switch
    {
        true => this with { Consent = ConsentState.Granted },
        false => this with { Consent = ConsentState.Denied },
        _ => this
    };

    public ActorContext WithOtp(bool? verified) => verified.HasValue ? this with { OtpVerified = verified } : this;
}
