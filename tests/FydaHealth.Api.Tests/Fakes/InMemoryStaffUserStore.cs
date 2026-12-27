using System.Collections.Concurrent;
using FaydHealth.Api.Modules.IdentityConsent.Models;

namespace FaydHealth.Api.Modules.IdentityConsent.Services;

public sealed class InMemoryStaffUserStore : IStaffUserStore
{
    private readonly ConcurrentDictionary<Guid, StaffUser> _users = new();

    public Task<StaffUser?> FindByPhoneAsync(string phoneNumber, CancellationToken cancellationToken = default)
    {
        var normalized = IdentityNormalization.NormalizePhone(phoneNumber);
        return Task.FromResult(_users.Values.FirstOrDefault(
            user => string.Equals(user.NormalizedPhone, normalized, StringComparison.Ordinal)));
    }

    public Task<StaffUser?> GetAsync(Guid staffId, CancellationToken cancellationToken = default)
    {
        _users.TryGetValue(staffId, out var user);
        return Task.FromResult(user);
    }

    public Task AddAsync(StaffUser user, CancellationToken cancellationToken = default)
    {
        user.NormalizedPhone = IdentityNormalization.NormalizePhone(user.PhoneNumber);
        _users[user.Id] = user;
        return Task.CompletedTask;
    }

    public Task UpdateAsync(StaffUser user, CancellationToken cancellationToken = default)
    {
        user.NormalizedPhone = IdentityNormalization.NormalizePhone(user.PhoneNumber);
        _users[user.Id] = user;
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<StaffUser>> ListAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyList<StaffUser>>(_users.Values.ToList());
}
