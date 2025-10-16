using Microsoft.Extensions.Logging;
using IdentitySvc.Storage;

namespace IdentitySvc.Services;

public sealed class IdentityService(
    ILogger<IdentityService> log,
    ITenantProvisioningRepository tenants,
    IUserRepository users,
    IRoleRepository roles,
    IPasswordHasher hasher,
    ITokenService tokens) : IIdentityService
{
    public async Task<(Guid TenantId, Guid AdminUserId)> OnboardAsync(
        string tenantName, string adminEmail, string adminPassword, string adminName, CancellationToken ct)
    {
        log.LogInformation("Onboarding tenant {TenantName} / admin {AdminEmail}", tenantName, adminEmail);

        // Stage 1: temp hash (tenantId is unknown; use Guid.Empty to satisfy proc input)
        var tempHash = hasher.Hash(adminPassword, Guid.Empty);

        var (tenantId, adminUserId) = await tenants.OnboardAsync(tenantName, adminEmail, tempHash, adminName, ct);

        // Stage 2: final hash bound to real tenantId
        var finalHash = hasher.Hash(adminPassword, tenantId);
        await users.UpdatePasswordHashAsync(tenantId, adminUserId, finalHash, ct);

        log.LogInformation("Onboarding complete TenantId={TenantId} AdminUserId={AdminUserId}", tenantId, adminUserId);
        return (tenantId, adminUserId);
    }

    public async Task<(string Jwt, Guid UserId, string DisplayName, string[] Roles, string[] Perms)?> LoginAsync(
        Guid tenantId, string email, string password, CancellationToken ct)
    {
        log.LogInformation("Login attempt tenant={TenantId} email={Email}", tenantId, email);

        var row = await users.GetByEmailAsync(tenantId, email, ct);
        if (row is null)
        {
            log.LogWarning("Login failed (no user) tenant={TenantId} email={Email}", tenantId, email);
            return null;
        }

        var (userId, displayName, storedHash) = row.Value;
        var expected = hasher.Hash(password, tenantId);

        if (!storedHash.SequenceEqual(expected))
        {
            log.LogWarning("Login failed (bad password) tenant={TenantId} userId={UserId}", tenantId, userId);
            return null;
        }

        var r = await roles.GetRolesAsync(tenantId, userId, ct);
        var p = await roles.GetPermissionsAsync(tenantId, userId, ct);

        var jwt = tokens.Issue(userId, tenantId, email, displayName, r, p);

        log.LogInformation("Login success tenant={TenantId} userId={UserId}", tenantId, userId);
        return (jwt, userId, displayName, r, p);
    }
}

