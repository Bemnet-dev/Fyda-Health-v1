using FydaHealth.Api.Data;
using FaydHealth.Api.Modules.IdentityConsent.Models;
using Microsoft.EntityFrameworkCore;

namespace FaydHealth.Api.Modules.IdentityConsent.Services;

public sealed class PostgresStaffUserStore(
    IdentityDbContext db,
    TimeProvider? timeProvider = null) : IStaffUserStore
{
    private readonly TimeProvider _timeProvider = timeProvider ?? TimeProvider.System;

    public async Task<StaffUser?> FindByPhoneAsync(string phoneNumber, CancellationToken cancellationToken = default)
    {
        var normalized = IdentityNormalization.NormalizePhone(phoneNumber);
        return await db.StaffUsers
            .AsNoTracking()
            .FirstOrDefaultAsync(user => user.NormalizedPhone == normalized, cancellationToken);
    }

    public async Task<StaffUser?> GetAsync(Guid staffId, CancellationToken cancellationToken = default)
    {
        return await db.StaffUsers
            .AsNoTracking()
            .FirstOrDefaultAsync(user => user.Id == staffId, cancellationToken);
    }

    public async Task AddAsync(StaffUser user, CancellationToken cancellationToken = default)
    {
        user.NormalizedPhone = IdentityNormalization.NormalizePhone(user.PhoneNumber);
        user.Roles = FaydHealth.Api.Shared.Authorization.AuthorizationRoles
            .NormalizeStaffRoles(user.Roles)
            .ToList();
        db.StaffUsers.Add(user);
        try
        {
            await db.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException ex) when (ex.IsUniqueViolation())
        {
            db.Entry(user).State = EntityState.Detached;
        }
    }

    public async Task UpdateAsync(StaffUser user, CancellationToken cancellationToken = default)
    {
        var existing = await db.StaffUsers
            .FirstOrDefaultAsync(candidate => candidate.Id == user.Id, cancellationToken);

        if (existing is null)
        {
            await AddAsync(user, cancellationToken);
            return;
        }

        var originalRoles = FaydHealth.Api.Shared.Authorization.AuthorizationRoles
            .NormalizeStaffRoles(existing.Roles);
        var updatedRoles = FaydHealth.Api.Shared.Authorization.AuthorizationRoles
            .NormalizeStaffRoles(user.Roles);
        var originalFacilityId = existing.FacilityId;
        var accessContextChanged =
            !user.IsActive ||
            !originalRoles.SequenceEqual(updatedRoles, StringComparer.Ordinal) ||
            originalFacilityId != user.FacilityId;

        existing.FullName = user.FullName;
        existing.PhoneNumber = user.PhoneNumber;
        existing.NormalizedPhone = IdentityNormalization.NormalizePhone(user.PhoneNumber);
        existing.PasswordHash = user.PasswordHash;
        existing.Roles = updatedRoles.ToList();
        existing.FacilityId = user.FacilityId;
        existing.IsActive = user.IsActive;

        if (accessContextChanged)
        {
            var now = _timeProvider.GetUtcNow();
            var tokens = await db.StaffRefreshTokens
                .Where(token => token.StaffUserId == user.Id && token.RevokedAt == null)
                .ToListAsync(cancellationToken);
            foreach (var token in tokens)
            {
                token.RevokedAt = now;
            }
        }

        await db.SaveChangesAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<StaffUser>> ListAsync(CancellationToken cancellationToken = default)
    {
        return await db.StaffUsers.AsNoTracking().ToListAsync(cancellationToken);
    }
}
