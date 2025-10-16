namespace IdentitySvc.Storage;

public interface IUserRepository
{
    Task<(Guid UserId, string DisplayName, byte[] PasswordHash)?> GetByEmailAsync(Guid tenantId, string email, CancellationToken ct);
    Task UpdatePasswordHashAsync(Guid tenantId, Guid userId, byte[] hash, CancellationToken ct);
}
