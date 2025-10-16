namespace IdentitySvc.Storage;

public interface IRoleRepository
{
    Task<string[]> GetRolesAsync(Guid tenantId, Guid userId, CancellationToken ct);
    Task<string[]> GetPermissionsAsync(Guid tenantId, Guid userId, CancellationToken ct);
}
