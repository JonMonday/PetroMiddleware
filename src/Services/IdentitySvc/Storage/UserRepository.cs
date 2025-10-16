using Dapper;
using Microsoft.Data.SqlClient;
using PetroMiddleware.Shared.SqlServer;

namespace IdentitySvc.Storage;

public sealed class UserRepository(ISqlConnFactory factory) : IUserRepository
{
    public async Task<(Guid UserId, string DisplayName, byte[] PasswordHash)?> GetByEmailAsync(Guid tenantId, string email, CancellationToken ct)
    {
        using var conn = await factory.OpenForTenantAsync(tenantId, platform: false, ct);
        var row = await conn.QuerySingleOrDefaultAsync<(Guid, string, byte[])>(
            "SELECT TOP 1 UserId, DisplayName, PasswordHash FROM auth.Users WHERE Email=@e",
            new { e = email });
        return row == default ? null : row;
    }

    public async Task UpdatePasswordHashAsync(Guid tenantId, Guid userId, byte[] hash, CancellationToken ct)
    {
        using var conn = await factory.OpenForTenantAsync(tenantId, platform: true, ct); // platform ok for admin ops
        await conn.ExecuteAsync("UPDATE auth.Users SET PasswordHash=@h WHERE UserId=@u",
            new { h = hash, u = userId });
    }
}
