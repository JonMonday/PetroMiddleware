using Dapper;
using IdentitySvc.Models;
using Microsoft.Data.SqlClient;
using PetroMiddleware.Shared.SqlServer;
using System.Data;

namespace IdentitySvc.Storage;

public sealed class UserRepository(ISqlConnFactory factory) : IUserRepository
{
    private sealed class HeadRow
    {
        public bool Ok { get; init; }
        public string? Error { get; init; }
        public Guid? UserId { get; init; }         
        public string? DisplayName { get; init; }
        public string Email { get; init; } = string.Empty;
        public bool? MustChangePassword { get; init; }
    }
    public async Task<LoginDbResult?> LoginByHashAsync(
            Guid tenantId,
            string email,
            byte[] expectedHash,
            CancellationToken ct)
    {
        using var conn = await factory.OpenForTenantAsync(tenantId, platform: false, ct);

        using var grid = await conn.QueryMultipleAsync(
            "auth.usp_LoginByHash",
            new { tenantId, email, expectedHash },
            commandType: CommandType.StoredProcedure);

        var head = await grid.ReadSingleOrDefaultAsync<HeadRow>();
        if (head is null)
            return null; // proc not found or unexpected shape

        var roles = (await grid.ReadAsync<string>()).ToArray();
        var perms = (await grid.ReadAsync<string>()).ToArray();

        return new LoginDbResult(
            Ok: head.Ok,
            Error: head.Error,
            UserId: head.UserId,
            DisplayName: head.DisplayName,
            Email: head.Email,
            MustChangePassword: head.MustChangePassword,
            Roles: roles,
            Permissions: perms
        );
    }

    public async Task<(Guid UserId, string DisplayName, byte[] PasswordHash)?>
        GetByEmailAsync(Guid tenantId, string email, CancellationToken ct)
    {
        using var conn = await factory.OpenForTenantAsync(tenantId, platform: false, ct);

        const string sp = "auth.usp_User_GetByEmailForTenant";
        return await conn.QuerySingleOrDefaultAsync<(Guid, string, byte[])?>(sp,
            new { tenantId, email },
            commandType: CommandType.StoredProcedure);
    }

    public async Task UpdatePasswordHashAsync(Guid tenantId, Guid userId, byte[] hash, CancellationToken ct)
    {
        using var conn = await factory.OpenForTenantAsync(tenantId, platform: true, ct); // platform ok for admin ops
        await conn.ExecuteAsync("UPDATE auth.Users SET PasswordHash=@h WHERE UserId=@u",
            new { h = hash, u = userId });
    }

    public async Task<Guid> CreateUserWithRoleAsync(
    Guid tenantId, string email, string displayName, byte[] passwordHash, string roleCode, CancellationToken ct)
    {
        using var conn = await factory.OpenForTenantAsync(tenantId, platform: false, ct);

        var userId = await conn.ExecuteScalarAsync<Guid>(
            "auth.usp_User_CreateWithRole_debug",
            new { tenantId, email, displayName, passwordHash, roleCode },
            commandType: CommandType.StoredProcedure);

        return userId;
    }
}
