using IdentitySvc.Models;

namespace IdentitySvc.Storage;

public interface IUserRepository
{
    Task<LoginDbResult?> LoginByHashAsync
        (Guid tenantId,string email,byte[] expectedHash,CancellationToken ct);
    Task<(Guid UserId, string DisplayName, byte[] PasswordHash)?> GetByEmailAsync
        (Guid tenantId, string email, CancellationToken ct);
    Task UpdatePasswordHashAsync
        (Guid tenantId, Guid userId, byte[] hash, CancellationToken ct);
    Task<Guid> CreateUserWithRoleAsync(Guid tenantId, string email, string displayName, byte[] passwordHash, string roleCode, CancellationToken ct);
}
