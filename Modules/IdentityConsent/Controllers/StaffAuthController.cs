using FydaHealth.Api.Modules.Facilities.Services;
using FaydHealth.Api.Modules.IdentityConsent.DTOs;
using FaydHealth.Api.Modules.IdentityConsent.Models;
using FaydHealth.Api.Modules.IdentityConsent.Services;
using FaydHealth.Api.Shared.Auditing;
using FaydHealth.Api.Shared.Authorization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace FaydHealth.Api.Modules.IdentityConsent.Controllers;

[ApiController]
[Route("api/v1/auth/staff")]
public sealed class StaffAuthController(
    IStaffUserStore staffUserStore,
    IPasswordHasher passwordHasher,
    IOtpService otpService,
    ITokenService tokenService,
    IStaffRefreshTokenService refreshTokenService,
    IFacilityDirectory facilityDirectory,
    IAuditLogger auditLogger,
    TimeProvider timeProvider) : ControllerBase
{
    private readonly string _dummyPasswordHash = passwordHasher.Hash("dummy-password-value");

    [HttpPost("login")]
    [AllowAnonymous]
    public async Task<ActionResult<MfaChallengeResponseDTO>> Login(
        [FromBody] LoginDTO dto,
        CancellationToken cancellationToken)
    {
        var staff = await staffUserStore.FindByPhoneAsync(dto.PhoneNumber, cancellationToken);
        var passwordValid = passwordHasher.Verify(dto.Password, staff?.PasswordHash ?? _dummyPasswordHash);

        if (staff is null || !staff.IsActive || !passwordValid)
        {
            await auditLogger.RecordAsync(AuditEvent.Create(
                timeProvider.GetUtcNow(),
                "staff.login",
                "denied",
                actorId: staff?.Id,
                actorRole: staff is null ? null : FormatRoles(staff.Roles),
                facilityId: staff?.FacilityId,
                details: "Invalid credentials."), cancellationToken);

            return Unauthorized();
        }

        var challenge = await otpService.IssueAsync(staff.PhoneNumber, OtpPurpose.StaffMfa, staff.Id, cancellationToken);
        if (challenge.Status != OtpIssueStatus.Success)
        {
            return OtpIssueFailure(challenge.Status);
        }

        await auditLogger.RecordAsync(AuditEvent.Create(
            timeProvider.GetUtcNow(),
            "staff.login",
            "mfa-challenged",
            actorId: staff.Id,
            actorRole: FormatRoles(staff.Roles),
            facilityId: staff.FacilityId), cancellationToken);

        return Ok(new MfaChallengeResponseDTO
        {
            ChallengeId = challenge.ChallengeId!.Value,
            ExpiresAt = challenge.ExpiresAt!.Value
        });
    }

    [HttpPost("mfa")]
    [AllowAnonymous]
    public async Task<ActionResult<AuthTokenResponseDTO>> VerifyMfa(
        [FromBody] StaffMfaDTO dto,
        CancellationToken cancellationToken)
    {
        var verification = await otpService.VerifyAsync(dto.ChallengeId, dto.Code, cancellationToken);
        if (verification.Status != OtpVerificationStatus.Success || verification.Purpose != OtpPurpose.StaffMfa)
        {
            await auditLogger.RecordAsync(AuditEvent.Create(
                timeProvider.GetUtcNow(),
                "staff.mfa",
                "denied",
                consentRequestId: null,
                details: verification.Status.ToString()), cancellationToken);

            return VerificationFailure(verification.Status);
        }

        var staff = await staffUserStore.GetAsync(verification.SubjectId!.Value, cancellationToken);
        if (staff is null || !staff.IsActive)
        {
            return Unauthorized();
        }

        var roles = AuthorizationRoles.NormalizeStaffRoles(staff.Roles);
        if (roles.Length == 0)
        {
            await auditLogger.RecordAsync(AuditEvent.Create(
                timeProvider.GetUtcNow(),
                "staff.mfa",
                "denied",
                actorId: staff.Id,
                facilityId: staff.FacilityId,
                details: "Staff has no valid roles."), cancellationToken);
            return Unauthorized();
        }

        var facility = await facilityDirectory.GetAsync(staff.FacilityId, cancellationToken);
        if (facility is null)
        {
            await auditLogger.RecordAsync(AuditEvent.Create(
                timeProvider.GetUtcNow(),
                "staff.mfa",
                "denied",
                actorId: staff.Id,
                actorRole: FormatRoles(roles),
                facilityId: staff.FacilityId,
                details: "Staff facility not found."), cancellationToken);
            return Unauthorized();
        }

        var refreshToken = await refreshTokenService.IssueAsync(
            staff.Id,
            roles,
            staff.FacilityId,
            facility.Name,
            facility.Type,
            cancellationToken);
        var token = tokenService.CreateStaffToken(
            staff,
            refreshToken.IssuedAt,
            facility.Name,
            facility.Type);
        await auditLogger.RecordAsync(AuditEvent.Create(
            timeProvider.GetUtcNow(),
            "staff.mfa",
            "verified",
            actorId: staff.Id,
            actorRole: FormatRoles(roles),
            facilityId: staff.FacilityId), cancellationToken);

        return Ok(new AuthTokenResponseDTO
        {
            AccessToken = token.AccessToken,
            TokenType = "Bearer",
            ExpiresAt = token.ExpiresAt,
            Role = roles[0],
            Roles = roles,
            FacilityId = staff.FacilityId,
            FacilityName = facility.Name,
            FacilityType = facility.Type,
            FullName = staff.FullName,
            PhoneNumber = staff.PhoneNumber,
            RefreshToken = refreshToken.Token,
            RefreshTokenExpiresAt = refreshToken.ExpiresAt
        });
    }

    [HttpPost("refresh")]
    [AllowAnonymous]
    public async Task<ActionResult<AuthTokenResponseDTO>> Refresh(
        [FromBody] StaffRefreshDTO dto,
        CancellationToken cancellationToken)
    {
        var rotation = await refreshTokenService.RotateAsync(dto.RefreshToken, cancellationToken);
        if (rotation.Status != StaffRefreshRotationStatus.Success ||
            rotation.StaffId is null ||
            rotation.RefreshToken is null)
        {
            var detail = rotation.Status switch
            {
                StaffRefreshRotationStatus.Expired => "Refresh token expired.",
                StaffRefreshRotationStatus.Reused => "Refresh token reuse detected; session family revoked.",
                _ => "Invalid refresh token."
            };
            await auditLogger.RecordAsync(AuditEvent.Create(
                timeProvider.GetUtcNow(),
                "staff.refresh",
                "denied",
                actorId: rotation.StaffId,
                actorRole: FormatRoles(rotation.RolesSnapshot),
                facilityId: rotation.FacilityIdSnapshot,
                details: detail), cancellationToken);

            return Unauthorized();
        }

        var staff = await staffUserStore.GetAsync(rotation.StaffId.Value, cancellationToken);
        if (staff is null || !staff.IsActive)
        {
            await refreshTokenService.RevokeAllForStaffAsync(rotation.StaffId.Value, cancellationToken);
            await auditLogger.RecordAsync(AuditEvent.Create(
                timeProvider.GetUtcNow(),
                "staff.refresh",
                "denied",
                actorId: rotation.StaffId,
                actorRole: FormatRoles(staff?.Roles ?? rotation.RolesSnapshot),
                facilityId: staff?.FacilityId ?? rotation.FacilityIdSnapshot,
                details: "Staff account inactive."), cancellationToken);

            return Unauthorized();
        }

        var roles = AuthorizationRoles.NormalizeStaffRoles(staff.Roles);
        var snapshotRoles = AuthorizationRoles.NormalizeStaffRoles(rotation.RolesSnapshot);
        if (!roles.SequenceEqual(snapshotRoles, StringComparer.Ordinal) ||
            staff.FacilityId != rotation.FacilityIdSnapshot)
        {
            await refreshTokenService.RevokeAllForStaffAsync(staff.Id, cancellationToken);
            await auditLogger.RecordAsync(AuditEvent.Create(
                timeProvider.GetUtcNow(),
                "staff.refresh",
                "denied",
                actorId: staff.Id,
                actorRole: FormatRoles(staff.Roles),
                facilityId: staff.FacilityId,
                details: "Staff role or facility changed; refresh tokens revoked."), cancellationToken);

            return Unauthorized();
        }

        var facility = await facilityDirectory.GetAsync(staff.FacilityId, cancellationToken);
        if (facility is null ||
            !string.Equals(facility.Name, rotation.FacilityNameSnapshot, StringComparison.Ordinal) ||
            !string.Equals(facility.Type, rotation.FacilityTypeSnapshot, StringComparison.Ordinal))
        {
            await refreshTokenService.RevokeAllForStaffAsync(staff.Id, cancellationToken);
            await auditLogger.RecordAsync(AuditEvent.Create(
                timeProvider.GetUtcNow(),
                "staff.refresh",
                "denied",
                actorId: staff.Id,
                actorRole: FormatRoles(roles),
                facilityId: staff.FacilityId,
                details: "Staff facility metadata changed; refresh tokens revoked."), cancellationToken);
            return Unauthorized();
        }

        var token = tokenService.CreateStaffToken(
            staff,
            rotation.RefreshToken.IssuedAt,
            facility.Name,
            facility.Type);
        await auditLogger.RecordAsync(AuditEvent.Create(
            timeProvider.GetUtcNow(),
            "staff.refresh",
            rotation.IsGraceReplay ? "grace-replay" : "rotated",
            actorId: staff.Id,
            actorRole: FormatRoles(roles),
            facilityId: staff.FacilityId,
            details: rotation.IsGraceReplay ? "Grace window returned the previously rotated pair." : null),
            cancellationToken);

        return Ok(new AuthTokenResponseDTO
        {
            AccessToken = token.AccessToken,
            TokenType = "Bearer",
            ExpiresAt = token.ExpiresAt,
            Role = roles[0],
            Roles = roles,
            FacilityId = staff.FacilityId,
            FacilityName = facility.Name,
            FacilityType = facility.Type,
            FullName = staff.FullName,
            PhoneNumber = staff.PhoneNumber,
            RefreshToken = rotation.RefreshToken.Token,
            RefreshTokenExpiresAt = rotation.RefreshToken.ExpiresAt
        });
    }

    [HttpPost("logout")]
    [AllowAnonymous]
    public async Task<IActionResult> Logout(
        [FromBody] StaffRefreshDTO dto,
        CancellationToken cancellationToken)
    {
        if (dto is null || string.IsNullOrWhiteSpace(dto.RefreshToken))
        {
            return NoContent();
        }

        var revoked = await refreshTokenService.RevokeSessionAsync(dto.RefreshToken, cancellationToken);
        if (revoked is not null)
        {
            await auditLogger.RecordAsync(AuditEvent.Create(
                timeProvider.GetUtcNow(),
                "staff.logout",
                "revoked",
                actorId: revoked.StaffUserId,
                actorRole: FormatRoles(revoked.RolesSnapshot),
                facilityId: revoked.FacilityIdSnapshot), cancellationToken);
        }

        return NoContent();
    }

    [HttpPost("password-reset")]
    [AllowAnonymous]
    public async Task<IActionResult> RequestPasswordReset(
        [FromBody] PasswordResetRequestDTO dto,
        CancellationToken cancellationToken)
    {
        var staff = await staffUserStore.FindByPhoneAsync(dto.PhoneNumber, cancellationToken);
        if (staff is null)
        {
            // Do not reveal whether the phone number belongs to a staff account.
            return Accepted();
        }

        var challenge = await otpService.IssueAsync(staff.PhoneNumber, OtpPurpose.PasswordReset, staff.Id, cancellationToken);
        if (challenge.Status != OtpIssueStatus.Success)
        {
            return OtpIssueFailure(challenge.Status);
        }

        await auditLogger.RecordAsync(AuditEvent.Create(
            timeProvider.GetUtcNow(),
            "staff.password-reset",
            "requested",
            actorId: staff.Id,
            actorRole: FormatRoles(staff.Roles),
            facilityId: staff.FacilityId), cancellationToken);

        return Accepted(new MfaChallengeResponseDTO
        {
            ChallengeId = challenge.ChallengeId!.Value,
            ExpiresAt = challenge.ExpiresAt!.Value
        });
    }

    [HttpPost("password-reset/complete")]
    [AllowAnonymous]
    public async Task<IActionResult> CompletePasswordReset(
        [FromBody] PasswordResetCompleteDTO dto,
        CancellationToken cancellationToken)
    {
        var verification = await otpService.VerifyAsync(dto.ChallengeId, dto.Code, cancellationToken);
        if (verification.Status != OtpVerificationStatus.Success || verification.Purpose != OtpPurpose.PasswordReset)
        {
            return VerificationFailure(verification.Status);
        }

        var staff = await staffUserStore.GetAsync(verification.SubjectId!.Value, cancellationToken);
        if (staff is null || !staff.IsActive)
        {
            return Unauthorized();
        }

        staff.PasswordHash = passwordHasher.Hash(dto.NewPassword);
        await staffUserStore.UpdateAsync(staff, cancellationToken);
        await refreshTokenService.RevokeAllForStaffAsync(staff.Id, cancellationToken);
        await auditLogger.RecordAsync(AuditEvent.Create(
            timeProvider.GetUtcNow(),
            "staff.password-reset",
            "completed",
            actorId: staff.Id,
            actorRole: FormatRoles(staff.Roles),
            facilityId: staff.FacilityId), cancellationToken);

        return NoContent();
    }

    private static string FormatRoles(IEnumerable<string>? roles) =>
        AuthorizationRoles.FormatRoleSnapshot(roles);

    private ActionResult OtpIssueFailure(OtpIssueStatus status) => status switch
    {
        OtpIssueStatus.RateLimited => Problem(
            title: "Too many verification codes requested.",
            detail: "Wait before requesting another code.",
            statusCode: StatusCodes.Status429TooManyRequests),
        _ => Problem(
            title: "Verification code could not be sent.",
            statusCode: StatusCodes.Status400BadRequest)
    };

    private ActionResult VerificationFailure(OtpVerificationStatus status) => status switch
    {
        OtpVerificationStatus.TooManyAttempts => Problem(
            title: "Too many verification attempts.",
            detail: "Request a new code and try again later.",
            statusCode: StatusCodes.Status429TooManyRequests),
        OtpVerificationStatus.Expired => Problem(
            title: "The verification code has expired.",
            statusCode: StatusCodes.Status400BadRequest),
        OtpVerificationStatus.AlreadyUsed => Problem(
            title: "The verification code has already been used.",
            statusCode: StatusCodes.Status400BadRequest),
        _ => Problem(
            title: "The verification code is invalid.",
            statusCode: StatusCodes.Status400BadRequest)
    };
}
