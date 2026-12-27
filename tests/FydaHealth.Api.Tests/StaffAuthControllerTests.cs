using FaydHealth.Api.Configuration;
using FaydHealth.Api.Modules.IdentityConsent.Controllers;
using FaydHealth.Api.Modules.IdentityConsent.DTOs;
using FaydHealth.Api.Modules.IdentityConsent.Models;
using FaydHealth.Api.Modules.IdentityConsent.Services;
using FaydHealth.Api.Shared.Auditing;
using FaydHealth.Api.Shared.Authorization;
using FaydHealth.Api.Shared.Notifications;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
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
        Assert.Single(setup.RefreshTokens.Tokens);

        setup.Clock.Advance(TimeSpan.FromMinutes(1));
        var rotated = await setup.Controller.Refresh(
            new StaffRefreshDTO { RefreshToken = session.RefreshToken! },
            CancellationToken.None);
        var next = Assert.IsType<AuthTokenResponseDTO>(Assert.IsType<OkObjectResult>(rotated.Result).Value);

        Assert.NotEqual(session.RefreshToken, next.RefreshToken);
        Assert.NotEqual(session.AccessToken, next.AccessToken);
        Assert.Equal(Now.AddDays(7).AddMinutes(1), next.RefreshTokenExpiresAt);
        Assert.Equal(2, setup.RefreshTokens.Tokens.Count);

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

    private static async Task<Setup> CreateSetupAsync()
    {
        var clock = new MutableTimeProvider(Now);
        var staffStore = new InMemoryStaffUserStore();
        var staff = new StaffUser
        {
            Id = Guid.Parse("33333333-3333-3333-3333-333333333333"),
            FullName = "Dr. Selam Tesfaye",
            PhoneNumber = "0911000001",
            PasswordHash = new PasswordHasher().Hash("Passw0rd!"),
            Role = AuthorizationRoles.Doctor,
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
        var audit = new InMemoryAuditLogger(NullLogger<InMemoryAuditLogger>.Instance);
        var controller = new StaffAuthController(
            staffStore,
            new PasswordHasher(),
            new InMemoryOtpService(new NullNotificationSender(), clock, () => "123456"),
            new TokenService(options, clock),
            refreshTokens,
            audit,
            clock);
        return new Setup(clock, staff, refreshTokens, audit, controller);
    }

    private sealed record Setup(
        MutableTimeProvider Clock,
        StaffUser Staff,
        InMemoryStaffRefreshTokenService RefreshTokens,
        InMemoryAuditLogger Audit,
        StaffAuthController Controller);

    private sealed class MutableTimeProvider(DateTimeOffset now) : TimeProvider
    {
        private DateTimeOffset _now = now;

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan duration) => _now = _now.Add(duration);
    }

    private sealed class NullNotificationSender : INotificationSender
    {
        public Task SendOtpAsync(string phoneNumber, string code, string purpose, CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task SendConsentReceiptAsync(Guid patientId, Guid facilityId, string purpose, DateTimeOffset expiresAt, bool revoked, CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task SendEmergencyAccessNoticeAsync(Guid patientId, Guid facilityId, string reason, CancellationToken cancellationToken = default) => Task.CompletedTask;
    }
}
