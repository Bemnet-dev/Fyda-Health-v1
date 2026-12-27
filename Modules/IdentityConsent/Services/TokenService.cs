using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using FaydHealth.Api.Configuration;
using FaydHealth.Api.Modules.IdentityConsent.Models;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace FaydHealth.Api.Modules.IdentityConsent.Services;

public sealed class TokenService(
    IOptions<JwtOptions> options,
    TimeProvider timeProvider) : ITokenService
{
    private const string TokenTypeClaim = "token_type";
    private const string AccessTokenType = "access";
    private const string RefreshTokenType = "refresh";
    private readonly JwtOptions _options = options.Value;

    public IssuedToken CreateStaffToken(StaffUser user)
    {
        return CreateToken(
            StaffClaims(user).Append(new Claim(TokenTypeClaim, AccessTokenType)),
            TimeSpan.FromMinutes(_options.TokenLifetimeMinutes));
    }

    public IssuedToken CreateStaffRefreshToken(StaffUser user)
    {
        return CreateToken(
            StaffClaims(user).Append(new Claim(TokenTypeClaim, RefreshTokenType)),
            TimeSpan.FromDays(_options.RefreshTokenLifetimeDays));
    }

    public Guid? ValidateStaffRefreshToken(string refreshToken)
    {
        if (string.IsNullOrWhiteSpace(refreshToken))
        {
            return null;
        }

        var handler = new JwtSecurityTokenHandler();
        try
        {
            var principal = handler.ValidateToken(refreshToken, ValidationParameters(), out _);
            if (!string.Equals(principal.FindFirst(TokenTypeClaim)?.Value, RefreshTokenType, StringComparison.Ordinal))
            {
                return null;
            }

            var subject = principal.FindFirst(JwtRegisteredClaimNames.Sub)?.Value
                ?? principal.FindFirst(ClaimTypes.NameIdentifier)?.Value
                ?? principal.FindFirst("sub")?.Value;
            return Guid.TryParse(subject, out var staffId) ? staffId : null;
        }
        catch (Exception ex) when (ex is SecurityTokenException or ArgumentException)
        {
            return null;
        }
    }

    public IssuedToken CreatePatientToken(Guid patientId, string fullName)
    {
        return CreateToken(
        [
            new Claim(JwtRegisteredClaimNames.Sub, patientId.ToString()),
            new Claim(JwtRegisteredClaimNames.Name, fullName),
            new Claim("role", Shared.Authorization.AuthorizationRoles.Patient),
            new Claim(TokenTypeClaim, AccessTokenType)
        ], TimeSpan.FromMinutes(_options.TokenLifetimeMinutes));
    }

    private static IEnumerable<Claim> StaffClaims(StaffUser user) =>
    [
        new Claim(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
        new Claim(JwtRegisteredClaimNames.Name, user.FullName),
        new Claim("role", user.Role),
        new Claim("facility_id", user.FacilityId.ToString())
    ];

    private IssuedToken CreateToken(IEnumerable<Claim> claims, TimeSpan lifetime)
    {
        var now = timeProvider.GetUtcNow();
        var expiresAt = now.Add(lifetime);
        var credentials = new SigningCredentials(
            new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_options.SigningKey)),
            SecurityAlgorithms.HmacSha256);

        var descriptor = new SecurityTokenDescriptor
        {
            Subject = new ClaimsIdentity(claims),
            Issuer = _options.Issuer,
            Audience = _options.Audience,
            NotBefore = now.UtcDateTime,
            Expires = expiresAt.UtcDateTime,
            SigningCredentials = credentials
        };

        var handler = new JwtSecurityTokenHandler();
        var token = handler.CreateToken(descriptor);
        return new IssuedToken(handler.WriteToken(token), expiresAt);
    }

    private TokenValidationParameters ValidationParameters() => new()
    {
        ValidateIssuer = true,
        ValidIssuer = _options.Issuer,
        ValidateAudience = true,
        ValidAudience = _options.Audience,
        ValidateIssuerSigningKey = true,
        IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_options.SigningKey)),
        ValidateLifetime = true,
        RequireExpirationTime = true,
        ClockSkew = TimeSpan.FromMinutes(1)
    };
}
