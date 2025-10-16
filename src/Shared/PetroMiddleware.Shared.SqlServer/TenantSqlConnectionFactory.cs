using Microsoft.Data.SqlClient;
using System.Data;
using System.Security.Claims;

namespace PetroMiddleware.Shared.SqlServer;

/// <summary>
/// Opens a SqlConnection and sets SESSION_CONTEXT (TenantId, IsPlatformUser) for RLS.
/// </summary>
public sealed class TenantSqlConnectionFactory(string connectionString) : ISqlConnFactory
{
    public async Task<SqlConnection> OpenAsync(ClaimsPrincipal user, CancellationToken ct)
    {
        var tenantId = Guid.Parse(user.FindFirst("tenant_id")?.Value ?? throw new InvalidOperationException("Missing tenant_id claim"));
        var platform = user.IsInRole("PlatformAdmin");
        return await OpenCoreAsync(tenantId, platform, ct);
    }

    public Task<SqlConnection> OpenForTenantAsync(Guid tenantId, bool platform, CancellationToken ct)
        => OpenCoreAsync(tenantId, platform, ct);

    private async Task<SqlConnection> OpenCoreAsync(Guid tenantId, bool platform, CancellationToken ct)
    {
        var conn = new SqlConnection(connectionString);
        await conn.OpenAsync(ct);

        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            EXEC sys.sp_set_session_context @key=N'TenantId', @value=@t;
            EXEC sys.sp_set_session_context @key=N'IsPlatformUser', @value=@p;
        """;
        cmd.Parameters.Add(new SqlParameter("@t", SqlDbType.UniqueIdentifier) { Value = tenantId });
        cmd.Parameters.Add(new SqlParameter("@p", SqlDbType.Bit) { Value = platform });
        await cmd.ExecuteNonQueryAsync(ct);

        return conn;
    }
}