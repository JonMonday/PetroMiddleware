using System.Data;
using Dapper;
using Microsoft.Data.SqlClient;
using PetroMiddleware.Shared.SqlServer;

namespace IdentitySvc.Storage;

public sealed class TenantProvisioningRepository(ISqlConnFactory factory) : ITenantProvisioningRepository
{
    public async Task<(Guid TenantId, Guid AdminUserId)> OnboardAsync(
        string tenantName, string adminEmail, byte[] tempPwdHash, string adminName, CancellationToken ct)
    {
        using var conn = await factory.OpenForTenantAsync(Guid.Empty, platform: true, ct); // platform scope to create tenant
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "auth.sp_OnboardTenant";
        cmd.CommandType = CommandType.StoredProcedure;

        var pTenantId = new SqlParameter("@TenantId", SqlDbType.UniqueIdentifier) { Direction = ParameterDirection.Output };
        var pAdminUserId = new SqlParameter("@AdminUserId", SqlDbType.UniqueIdentifier) { Direction = ParameterDirection.Output };
        cmd.Parameters.Add(pTenantId);
        cmd.Parameters.Add(new SqlParameter("@TenantName", tenantName));
        cmd.Parameters.Add(pAdminUserId);
        cmd.Parameters.Add(new SqlParameter("@AdminEmail", adminEmail));
        cmd.Parameters.Add(new SqlParameter("@AdminPwdHash", tempPwdHash));
        cmd.Parameters.Add(new SqlParameter("@AdminName", adminName));

        await cmd.ExecuteNonQueryAsync(ct);
        return ((Guid)pTenantId.Value, (Guid)pAdminUserId.Value);
    }
}
