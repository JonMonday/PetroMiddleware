using System.Security.Claims;
using Microsoft.Data.SqlClient;

namespace PetroMiddleware.Shared.SqlServer
{
    public interface ISqlConnFactory
    {
        Task<SqlConnection> OpenAsync(ClaimsPrincipal user, CancellationToken ct);
        Task<SqlConnection> OpenForTenantAsync(Guid tenantId, bool platform, CancellationToken ct);
    }
}
