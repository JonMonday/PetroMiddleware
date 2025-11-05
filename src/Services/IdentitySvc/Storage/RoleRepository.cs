using Dapper;
using PetroMiddleware.Shared.SqlServer;
using System.Data;

namespace IdentitySvc.Storage;

public sealed class RoleRepository(ISqlConnFactory factory) : IRoleRepository
{
    public async Task<string[]> GetRolesAsync(Guid tenantId, Guid userId, CancellationToken ct)
    {
        using var conn = await factory.OpenForTenantAsync(tenantId, false, ct);

        const string sp = "auth.usp_Roles_GetForUserTenant";
        var rows = await conn.QueryAsync<string>(sp,
            new { tenantId, userId },
            commandType: CommandType.StoredProcedure);
        return rows.ToArray();
    }


    public async Task<string[]> GetPermissionsAsync(Guid tenantId, Guid userId, CancellationToken ct)
    {
        using var conn = await factory.OpenForTenantAsync(tenantId, false, ct);

        const string sp = "auth.usp_Permissions_GetForUserTenant";
        var rows = await conn.QueryAsync<string>(sp,
            new { tenantId, userId },
            commandType: CommandType.StoredProcedure);
        return rows.ToArray(); 
    }

}

