using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using FydaHealth.Api.Common;
using FydaHealth.Api.Modules.Facilities.Services;
using FaydHealth.Api.Configuration;
using FaydHealth.Api.Modules.IdentityConsent.Controllers;
using FaydHealth.Api.Modules.IdentityConsent.DTOs;
using FaydHealth.Api.Modules.IdentityConsent.Models;
using FaydHealth.Api.Modules.IdentityConsent.Services;
using FaydHealth.Api.Shared.Auditing;
using FaydHealth.Api.Shared.Authorization;
using FaydHealth.Api.Shared.Notifications;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace FydaHealth.Api.Tests;

public sealed class StaffAuthControllerTests
{
    private static readonly DateTimeOffset Now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly Guid FacilityId = Guid.Parse("22222222-2222-2222-2222-222222222222");

    [Fact]
    public async Task MfaIssuesRefreshTokenAndRefreshRotatesSingleUseFamily()
    {
        var setup = await CreateSetupAsync();
        var session = await SignInAsync(setup.Controller);

        Assert.False(string.IsNullOrWhiteSpace(session.RefreshToken));
        Assert.NotEqual(session.AccessToken, session.RefreshToken);
        Assert.Equal(Now.AddDays(7), session.RefreshTokenExpiresAt);
        Assert.Equal("Test Facility", session.FacilityName);
        Assert.Equal("Hospital", session.FacilityType);
        Assert.Single(setup.RefreshTokens.Tokens);

        var handler = new JwtSecurityTokenHandler { MapInboundClaims = false };
        var token = handler.ReadJwtToken(session.AccessToken);
        Assert.Equal("Test Facility", token.Claims.Single(claim => claim.Type == "facility_name").Value);
        Assert.Equal("Hospital", token.Claims.Single(claim => claim.Type == "facility_type").Value);

        setup.Clock.Advance(TimeSpan.FromMinutes(1));
        var rotated = await setup.Controller.Refresh(
            new StaffRefreshDTO { RefreshToken = session.RefreshToken! },
            CancellationToken.None);
        var next = Assert.IsType<AuthTokenResponseDTO>(Assert.IsType<OkObjectResult>(rotated.Result).Value);

        Assert.NotEqual(session.RefreshToken, next.RefreshToken);
        Assert.NotEqual(session.AccessToken, next.AccessToken);
        Assert.Equal(Now.AddDays(7).AddMinutes(1), next.RefreshTokenExpiresAt);
        Assert.Equal("Test Facility", next.FacilityName);
        Assert.Equal("Hospital", next.FacilityType);
        Assert.Equal(2, setup.RefreshTokens.Tokens.Count);

        setup.Clock.Advance(TimeSpan.FromSeconds(16));
        var replay = await setup.Controller.Refresh(
            new StaffRefreshDTO { RefreshToken = session.RefreshToken! },
            CancellationToken.None);
        Assert.IsType<UnauthorizedResult>(replay.Result);

        var afterFamilyRevocation = await setup.Controller.Refresh(
            new StaffRefreshDTO { RefreshToken = next.RefreshToken! },
            CancellationToken.None);
        Assert.IsType<UnauthorizedResult>(afterFamilyRevocation.Result);
        Assert.All(setup.RefreshTokens.Tokens, token => Assert.NotNull(token.RevokedAt));
        Assert.Contains(setup.Audit.Events, auditEvent =>
            auditEvent.Action == "staff.refresh" &&
            auditEvent.Outcome == "denied" &&
            auditEvent.Details?.Contains("reuse", StringComparison.OrdinalIgnoreCase) == true);
    }

    [Fact]
    public async Task MultiRoleTokenContainsEveryFacilityRoleAndAuthorizesEachRole()
    {
        var setup = await CreateSetupAsync([AuthorizationRoles.Nurse, AuthorizationRoles.Doctor]);
        var session = await SignInAsync(setup.Controller);

        Assert.Equal(AuthorizationRoles.Doctor, session.Role);
        Assert.Equal(new[] { AuthorizationRoles.Doctor, AuthorizationRoles.Nurse }, session.Roles);
        Assert.Equal("Hospital", session.FacilityType);

        var jwt = new JwtSecurityTokenHandler { MapInboundClaims = false }.ReadJwtToken(session.AccessToken);
        var roleClaims = jwt.Claims
            .Where(claim => claim.Type == "role")
            .Select(claim => claim.Value)
            .ToArray();
        Assert.Equal(new[] { AuthorizationRoles.Doctor, AuthorizationRoles.Nurse }, roleClaims);
        Assert.Equal("Hospital", jwt.Claims.Single(claim => claim.Type == "facility_type").Value);

        var principal = ValidateToken(session.AccessToken);
        Assert.True(principal.IsInRole(AuthorizationRoles.Doctor));
        Assert.True(principal.IsInRole(AuthorizationRoles.Nurse));
        Assert.False(principal.IsInRole(AuthorizationRoles.FacilityAdmin));

        var actor = ActorContext.FromHttp(new DefaultHttpContext { User = principal });
        Assert.Equal(new[] { AuthorizationRoles.Doctor, AuthorizationRoles.Nurse }, actor.NormalizedRoles);
        Assert.True(actor.IsRole(AuthorizationRoles.Doctor));
        Assert.True(actor.IsRole(AuthorizationRoles.Nurse));
        Assert.False(actor.IsRole(AuthorizationRoles.FacilityAdmin));
    }

    [Fact]
    public async Task RefreshPreservesSelectedFacilityRolesAndFacilityType()
    {
        var setup = await CreateSetupAsync(
            [AuthorizationRoles.FacilityAdmin, AuthorizationRoles.Pharmacist],
            "Pharmacy");
        var session = await SignInAsync(setup.Controller);
        setup.Clock.Advance(TimeSpan.FromMinutes(1));

        var rotated = await setup.Controller.Refresh(
            new StaffRefreshDTO { RefreshToken = session.RefreshToken! },
            CancellationToken.None);
        var next = Assert.IsType<AuthTokenResponseDTO>(
            Assert.IsType<OkObjectResult>(rotated.Result).Value);

        var expectedRoles = new[] { AuthorizationRoles.Pharmacist, AuthorizationRoles.FacilityAdmin };
        Assert.Equal(expectedRoles, session.Roles);
        Assert.Equal(expectedRoles, next.Roles);
        Assert.Equal(session.Role, next.Role);
        Assert.Equal(session.FacilityId, next.FacilityId);
        Assert.Equal("Pharmacy", session.FacilityType);
        Assert.Equal("Pharmacy", next.FacilityType);

        var jwt = new JwtSecurityTokenHandler { MapInboundClaims = false }.ReadJwtToken(next.AccessToken);
        Assert.Equal(
            expectedRoles,
            jwt.Claims.Where(claim => claim.Type == "role").Select(claim => claim.Value).ToArray());
        Assert.Equal("Pharmacy", jwt.Claims.Single(claim => claim.Type == "facility_type").Value);
        Assert.Equal(session.FacilityId.ToString(), jwt.Claims.Single(claim => claim.Type == "facility_id").Value);
    }

    [Theory]
    [InlineData("Hospital")]
    [InlineData("Clinic")]
    [InlineData("Pharmacy")]
    public async Task AccessTokenAndResponseCarryFacilityType(string facilityType)
    {
        var setup = await CreateSetupAsync(facilityType: facilityType);
        var session = await SignInAsync(setup.Controller);

        Assert.Equal(facilityType, session.FacilityType);
        var jwt = new JwtSecurityTokenHandler { MapInboundClaims = false }.ReadJwtToken(session.AccessToken);
        Assert.Equal(facilityType, jwt.Claims.Single(claim => claim.Type == "facility_type").Value);
    }

    [Fact]
    public async Task MfaNormalizesStaffRolesAndNeverIncludesPatientOrUnknownRoles()
    {
        var setup = await CreateSetupAsync(
            [AuthorizationRoles.Doctor, AuthorizationRoles.Patient, "Unknown", AuthorizationRoles.Doctor]);
        var session = await SignInAsync(setup.Controller);

        Assert.Equal(AuthorizationRoles.Doctor, session.Role);
        Assert.Equal(new[] { AuthorizationRoles.Doctor }, session.Roles);
        var jwt = new JwtSecurityTokenHandler { MapInboundClaims = false }.ReadJwtToken(session.AccessToken);
        Assert.Equal(
            new[] { AuthorizationRoles.Doctor },
            jwt.Claims.Where(claim => claim.Type == "role").Select(claim => claim.Value).ToArray());
    }

    [Fact]
    public async Task RefreshGraceWindowReturnsSamePairThenLaterReuseRevokesAndAudits()
    {
        var setup = await CreateSetupAsync();
        var session = await SignInAsync(setup.Controller);

        setup.Clock.Advance(TimeSpan.FromMinutes(1));
        var rotated = await setup.Controller.Refresh(
            new StaffRefreshDTO { RefreshToken = session.RefreshToken! },
            CancellationToken.None);
        var next = Assert.IsType<AuthTokenResponseDTO>(
            Assert.IsType<OkObjectResult>(rotated.Result).Value);

        setup.Clock.Advance(TimeSpan.FromSeconds(10));
        var grace = await setup.Controller.Refresh(
            new StaffRefreshDTO { RefreshToken = session.RefreshToken! },
            CancellationToken.None);
        var replayed = Assert.IsType<AuthTokenResponseDTO>(
            Assert.IsType<OkObjectResult>(grace.Result).Value);

        Assert.Equal(next.AccessToken, replayed.AccessToken);
        Assert.Equal(next.RefreshToken, replayed.RefreshToken);
        Assert.Equal(next.ExpiresAt, replayed.ExpiresAt);
        Assert.Equal(next.RefreshTokenExpiresAt, replayed.RefreshTokenExpiresAt);
        Assert.Equal(2, setup.RefreshTokens.Tokens.Count);
        Assert.All(setup.RefreshTokens.Tokens, token => Assert.Null(token.RevokedAt));
        Assert.Contains(setup.Audit.Events, auditEvent =>
            auditEvent.Action == "staff.refresh" &&
            auditEvent.Outcome == "grace-replay");

        setup.Clock.Advance(TimeSpan.FromSeconds(6));
        var reuse = await setup.Controller.Refresh(
            new StaffRefreshDTO { RefreshToken = session.RefreshToken! },
            CancellationToken.None);

        Assert.IsType<UnauthorizedResult>(reuse.Result);
        Assert.All(setup.RefreshTokens.Tokens, token => Assert.NotNull(token.RevokedAt));
        Assert.Contains(setup.Audit.Events, auditEvent =>
            auditEvent.Action == "staff.refresh" &&
            auditEvent.Outcome == "denied" &&
            auditEvent.Details?.Contains("reuse", StringComparison.OrdinalIgnoreCase) == true);
    }

    [Fact]
    public async Task AccessTokenIsRejectedAtRefreshEndpoint()
    {
        var setup = await CreateSetupAsync();
        var session = await SignInAsync(setup.Controller);

        var result = await setup.Controller.Refresh(
            new StaffRefreshDTO { RefreshToken = session.AccessToken },
            CancellationToken.None);

        Assert.IsType<UnauthorizedResult>(result.Result);
        Assert.Contains(setup.Audit.Events, auditEvent =>
            auditEvent.Action == "staff.refresh" &&
            auditEvent.Outcome == "denied" &&
            auditEvent.Details == "Invalid refresh token.");
        Assert.All(setup.RefreshTokens.Tokens, token => Assert.Null(token.RevokedAt));
    }

    [Fact]
    public async Task OpaqueRefreshTokenIsRejectedAsJwtBearerToken()
    {
        var setup = await CreateSetupAsync();
        var session = await SignInAsync(setup.Controller);
        var handler = new JwtSecurityTokenHandler();

        Assert.True(handler.CanReadToken(session.AccessToken));
        Assert.False(handler.CanReadToken(session.RefreshToken!));
        Assert.ThrowsAny<Exception>(() => handler.ReadJwtToken(session.RefreshToken!));
    }

    [Fact]
    public async Task RefreshRejectsRoleChangeAndRevokesAllStaffTokens()
    {
        var setup = await CreateSetupAsync();
        var session = await SignInAsync(setup.Controller);
        setup.Staff.Roles = [AuthorizationRoles.Nurse];

        var result = await setup.Controller.Refresh(
            new StaffRefreshDTO { RefreshToken = session.RefreshToken! },
            CancellationToken.None);

        Assert.IsType<UnauthorizedResult>(result.Result);
        Assert.All(setup.RefreshTokens.Tokens, token => Assert.NotNull(token.RevokedAt));
        Assert.Contains(setup.Audit.Events, auditEvent =>
            auditEvent.Action == "staff.refresh" &&
            auditEvent.Outcome == "denied" &&
            auditEvent.Details == "Staff role or facility changed; refresh tokens revoked.");
    }

    [Fact]
    public async Task RefreshRejectsAddedRoleAndRevokesAllStaffTokens()
    {
        var setup = await CreateSetupAsync();
        var session = await SignInAsync(setup.Controller);
        setup.Staff.Roles = [AuthorizationRoles.Doctor, AuthorizationRoles.Nurse];

        var result = await setup.Controller.Refresh(
            new StaffRefreshDTO { RefreshToken = session.RefreshToken! },
            CancellationToken.None);

        Assert.IsType<UnauthorizedResult>(result.Result);
        Assert.All(setup.RefreshTokens.Tokens, token => Assert.NotNull(token.RevokedAt));
        Assert.Contains(setup.Audit.Events, auditEvent =>
            auditEvent.Action == "staff.refresh" &&
            auditEvent.Outcome == "denied" &&
            auditEvent.Details == "Staff role or facility changed; refresh tokens revoked.");
    }

    [Fact]
    public async Task RefreshRejectsRemovedRoleAndRevokesAllStaffTokens()
    {
        var setup = await CreateSetupAsync([AuthorizationRoles.Doctor, AuthorizationRoles.Nurse]);
        var session = await SignInAsync(setup.Controller);
        setup.Staff.Roles = [AuthorizationRoles.Doctor];

        var result = await setup.Controller.Refresh(
            new StaffRefreshDTO { RefreshToken = session.RefreshToken! },
            CancellationToken.None);

        Assert.IsType<UnauthorizedResult>(result.Result);
        Assert.All(setup.RefreshTokens.Tokens, token => Assert.NotNull(token.RevokedAt));
        Assert.Contains(setup.Audit.Events, auditEvent =>
            auditEvent.Action == "staff.refresh" &&
            auditEvent.Outcome == "denied" &&
            auditEvent.Details == "Staff role or facility changed; refresh tokens revoked.");
    }

    [Fact]
    public async Task RefreshRejectsFacilityChangeAndRevokesAllStaffTokens()
    {
        var setup = await CreateSetupAsync();
        var session = await SignInAsync(setup.Controller);
        setup.Staff.FacilityId = Guid.Parse("99999999-9999-9999-9999-999999999999");

        var result = await setup.Controller.Refresh(
            new StaffRefreshDTO { RefreshToken = session.RefreshToken! },
            CancellationToken.None);

        Assert.IsType<UnauthorizedResult>(result.Result);
        Assert.All(setup.RefreshTokens.Tokens, token => Assert.NotNull(token.RevokedAt));
        Assert.Contains(setup.Audit.Events, auditEvent =>
            auditEvent.Action == "staff.refresh" &&
            auditEvent.Outcome == "denied" &&
            auditEvent.Details == "Staff role or facility changed; refresh tokens revoked.");
    }

    [Fact]
    public async Task RefreshRejectsFacilityMetadataChangeAndRevokesAllStaffTokens()
    {
        var setup = await CreateSetupAsync();
        var session = await SignInAsync(setup.Controller);
        setup.Facilities.Update(FacilityId, name: "Test Facility", type: "Clinic");

        var result = await setup.Controller.Refresh(
            new StaffRefreshDTO { RefreshToken = session.RefreshToken! },
            CancellationToken.None);

        Assert.IsType<UnauthorizedResult>(result.Result);
        Assert.All(setup.RefreshTokens.Tokens, token => Assert.NotNull(token.RevokedAt));
        Assert.Contains(setup.Audit.Events, auditEvent =>
            auditEvent.Action == "staff.refresh" &&
            auditEvent.Outcome == "denied" &&
            auditEvent.Details == "Staff facility metadata changed; refresh tokens revoked.");
    }

    [Fact]
    public async Task LogoutRevokesOnlyPresentedSessionFamilyAndWritesAudit()
    {
        var setup = await CreateSetupAsync();
        var first = await SignInAsync(setup.Controller);
        var second = await SignInAsync(setup.Controller);
        var firstFamily = setup.RefreshTokens.Tokens
            .Single(token => token.RawToken == first.RefreshToken).FamilyId;
        var secondFamily = setup.RefreshTokens.Tokens
            .Single(token => token.RawToken == second.RefreshToken).FamilyId;

        var result = await setup.Controller.Logout(
            new StaffRefreshDTO { RefreshToken = first.RefreshToken! },
            CancellationToken.None);

        Assert.IsType<NoContentResult>(result);
        Assert.All(
            setup.RefreshTokens.Tokens.Where(token => token.FamilyId == firstFamily),
            token => Assert.NotNull(token.RevokedAt));
        Assert.All(
            setup.RefreshTokens.Tokens.Where(token => token.FamilyId == secondFamily),
            token => Assert.Null(token.RevokedAt));
        Assert.Contains(setup.Audit.Events, auditEvent =>
            auditEvent.Action == "staff.logout" &&
            auditEvent.Outcome == "revoked" &&
            auditEvent.ActorId == setup.Staff.Id);

        var loggedOutRefresh = await setup.Controller.Refresh(
            new StaffRefreshDTO { RefreshToken = first.RefreshToken! },
            CancellationToken.None);
        Assert.IsType<UnauthorizedResult>(loggedOutRefresh.Result);

        var secondRefresh = await setup.Controller.Refresh(
            new StaffRefreshDTO { RefreshToken = second.RefreshToken! },
            CancellationToken.None);
        Assert.IsType<OkObjectResult>(secondRefresh.Result);
    }

    [Fact]
    public async Task StaffStoreUpdateRevokesRefreshTokensOnDeactivationRoleOrFacilityChange()
    {
        await AssertStoreUpdateRevokesAsync(staff => staff.IsActive = false);
        await AssertStoreUpdateRevokesAsync(staff => staff.Roles = [AuthorizationRoles.Nurse]);
        await AssertStoreUpdateRevokesAsync(staff => staff.Roles = [AuthorizationRoles.Doctor, AuthorizationRoles.Nurse]);
        await AssertStoreUpdateRevokesAsync(staff => staff.FacilityId = Guid.NewGuid());
    }

    private static async Task AssertStoreUpdateRevokesAsync(Action<StaffUser> change)
    {
        var options = new DbContextOptionsBuilder<IdentityDbContext>()
            .UseInMemoryDatabase($"staff-store-tests-{Guid.NewGuid()}")
            .Options;
        await using var db = new IdentityDbContext(options);
        var staff = new StaffUser
        {
            Id = Guid.NewGuid(),
            FullName = "Dr. Test",
            PhoneNumber = "0911000099",
            PasswordHash = "hash",
            Roles = [AuthorizationRoles.Doctor],
            FacilityId = FacilityId,
            IsActive = true
        };
        var token = new StaffRefreshToken
        {
            Id = Guid.NewGuid(),
            StaffUserId = staff.Id,
            FamilyId = Guid.NewGuid(),
            TokenHash = Guid.NewGuid().ToString("N"),
            RolesSnapshot = staff.Roles.ToList(),
            FacilityIdSnapshot = staff.FacilityId,
            CreatedAt = Now,
            ExpiresAt = Now.AddDays(7)
        };
        db.StaffUsers.Add(staff);
        db.StaffRefreshTokens.Add(token);
        await db.SaveChangesAsync();
        db.Entry(staff).State = EntityState.Detached;

        change(staff);
        var store = new PostgresStaffUserStore(db, new FixedTimeProvider(Now));
        await store.UpdateAsync(staff);

        var updated = await db.StaffRefreshTokens.AsNoTracking().SingleAsync(item => item.Id == token.Id);
        Assert.NotNull(updated.RevokedAt);
    }

    [Fact]
    public async Task RefreshRejectsExpiredAndUnknownTokens()
    {
        var setup = await CreateSetupAsync();
        var session = await SignInAsync(setup.Controller);

        setup.Clock.Advance(TimeSpan.FromDays(8));
        var expired = await setup.Controller.Refresh(
            new StaffRefreshDTO { RefreshToken = session.RefreshToken! },
            CancellationToken.None);
        var unknown = await setup.Controller.Refresh(
            new StaffRefreshDTO { RefreshToken = "not-a-real-refresh-token" },
            CancellationToken.None);

        Assert.IsType<UnauthorizedResult>(expired.Result);
        Assert.IsType<UnauthorizedResult>(unknown.Result);
        Assert.Contains(setup.Audit.Events, auditEvent =>
            auditEvent.Action == "staff.refresh" &&
            auditEvent.Outcome == "denied" &&
            auditEvent.Details == "Refresh token expired.");
    }

    [Fact]
    public async Task RefreshRejectsInactiveStaffAndRevokesTokens()
    {
        var setup = await CreateSetupAsync();
        var session = await SignInAsync(setup.Controller);
        setup.Staff.IsActive = false;

        var result = await setup.Controller.Refresh(
            new StaffRefreshDTO { RefreshToken = session.RefreshToken! },
            CancellationToken.None);

        Assert.IsType<UnauthorizedResult>(result.Result);
        Assert.All(setup.RefreshTokens.Tokens, token => Assert.NotNull(token.RevokedAt));
        Assert.Contains(setup.Audit.Events, auditEvent =>
            auditEvent.Action == "staff.refresh" &&
            auditEvent.Outcome == "denied" &&
            auditEvent.Details == "Staff account inactive.");
    }

    [Fact]
    public async Task PasswordResetRevokesAllRefreshTokensForStaff()
    {
        var setup = await CreateSetupAsync();
        await SignInAsync(setup.Controller);

        var requested = await setup.Controller.RequestPasswordReset(
            new PasswordResetRequestDTO { PhoneNumber = setup.Staff.PhoneNumber },
            CancellationToken.None);
        var challenge = Assert.IsType<MfaChallengeResponseDTO>(
            Assert.IsType<AcceptedResult>(requested).Value);

        var completed = await setup.Controller.CompletePasswordReset(
            new PasswordResetCompleteDTO
            {
                ChallengeId = challenge.ChallengeId,
                Code = "123456",
                NewPassword = "NewPassw0rd!"
            },
            CancellationToken.None);

        Assert.IsType<NoContentResult>(completed);
        Assert.All(setup.RefreshTokens.Tokens, token => Assert.NotNull(token.RevokedAt));
    }

    private static ClaimsPrincipal ValidateToken(string accessToken)
    {
        var handler = new JwtSecurityTokenHandler { MapInboundClaims = false };
        return handler.ValidateToken(
            accessToken,
            new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidIssuer = "FydaHealth.Api",
                ValidateAudience = true,
                ValidAudience = "FydaHealth.Client",
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = new SymmetricSecurityKey(
                    System.Text.Encoding.UTF8.GetBytes("unit-test-signing-key-that-is-at-least-32-bytes-long")),
                ValidateLifetime = false,
                NameClaimType = "sub",
                RoleClaimType = "role"
            },
            out _);
    }

    private static async Task<AuthTokenResponseDTO> SignInAsync(StaffAuthController controller)
    {
        var login = await controller.Login(
            new LoginDTO { PhoneNumber = "0911000001", Password = "Passw0rd!" },
            CancellationToken.None);
        var challenge = Assert.IsType<MfaChallengeResponseDTO>(
            Assert.IsType<OkObjectResult>(login.Result).Value);

        var mfa = await controller.VerifyMfa(
            new StaffMfaDTO { ChallengeId = challenge.ChallengeId, Code = "123456" },
            CancellationToken.None);
        return Assert.IsType<AuthTokenResponseDTO>(Assert.IsType<OkObjectResult>(mfa.Result).Value);
    }

    private static async Task<Setup> CreateSetupAsync(
        IReadOnlyList<string>? roles = null,
        string facilityType = "Hospital")
    {
        var clock = new MutableTimeProvider(Now);
        var staffStore = new InMemoryStaffUserStore();
        var staff = new StaffUser
        {
            Id = Guid.Parse("33333333-3333-3333-3333-333333333333"),
            FullName = "Dr. Selam Tesfaye",
            PhoneNumber = "0911000001",
            PasswordHash = new PasswordHasher().Hash("Passw0rd!"),
            Roles = (roles ?? [AuthorizationRoles.Doctor]).ToList(),
            FacilityId = FacilityId,
            IsActive = true
        };
        await staffStore.AddAsync(staff);

        var options = Options.Create(new JwtOptions
        {
            Issuer = "FydaHealth.Api",
            Audience = "FydaHealth.Client",
            SigningKey = "unit-test-signing-key-that-is-at-least-32-bytes-long"
        });
        var refreshTokens = new InMemoryStaffRefreshTokenService(clock);
        var facilities = new InMemoryFacilityDirectory(new FacilitySummary(
            FacilityId,
            "Test Facility",
            facilityType,
            "Verified"));
        var audit = new InMemoryAuditLogger(NullLogger<InMemoryAuditLogger>.Instance);
        var controller = new StaffAuthController(
            staffStore,
            new PasswordHasher(),
            new InMemoryOtpService(new NullNotificationSender(), clock, () => "123456"),
            new TokenService(options, clock),
            refreshTokens,
            facilities,
            audit,
            clock);
        return new Setup(clock, staff, refreshTokens, facilities, audit, controller);
    }

    private sealed record Setup(
        MutableTimeProvider Clock,
        StaffUser Staff,
        InMemoryStaffRefreshTokenService RefreshTokens,
        InMemoryFacilityDirectory Facilities,
        InMemoryAuditLogger Audit,
        StaffAuthController Controller);

    private sealed class MutableTimeProvider(DateTimeOffset now) : TimeProvider
    {
        private DateTimeOffset _now = now;

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan duration) => _now = _now.Add(duration);
    }

    private sealed class FixedTimeProvider(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class NullNotificationSender : INotificationSender
    {
        public Task SendOtpAsync(string phoneNumber, string code, string purpose, CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task SendConsentReceiptAsync(Guid patientId, Guid facilityId, string purpose, DateTimeOffset expiresAt, bool revoked, CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task SendEmergencyAccessNoticeAsync(Guid patientId, Guid facilityId, string reason, CancellationToken cancellationToken = default) => Task.CompletedTask;
    }
}
