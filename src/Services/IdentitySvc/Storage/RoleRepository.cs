using Dapper;
using PetroMiddleware.Shared.SqlServer;

namespace IdentitySvc.Storage;

public sealed class RoleRepository(ISqlConnFactory factory) : IRoleRepository
{
    public async Task<string[]> GetRolesAsync(Guid tenantId, Guid userId, CancellationToken ct)
    {
        using var conn = await factory.OpenForTenantAsync(tenantId, false, ct);
        var rows = await conn.QueryAsync<string>(@"
            SELECT r.Name
            FROM auth.Roles r
            JOIN auth.UserRoles ur ON ur.RoleId = r.RoleId
            WHERE ur.UserId = @u", new { u = userId });
        return rows.ToArray();
    }

    public async Task<string[]> GetPermissionsAsync(Guid tenantId, Guid userId, CancellationToken ct)
    {
        using var conn = await factory.OpenForTenantAsync(tenantId, false, ct);
        var rows = await conn.QueryAsync<string>(@"
            SELECT CONCAT('perm:', p.Resource, ':', p.Action, ':', p.Scope)
            FROM auth.UserRoles ur
            JOIN auth.RolePermissions rp ON rp.RoleId = ur.RoleId
            JOIN auth.Permissions p ON p.PermissionId = rp.PermissionId
            WHERE ur.UserId = @u", new { u = userId });
        return rows.ToArray();
    }
}

