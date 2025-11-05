using IdentitySvc.Storage;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Logging;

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

    public async Task<(string Jwt, Guid UserId, string DisplayName, string[] Roles, string[] Perms)?>
        LoginAsync(Guid tenantId, string email, string password, CancellationToken ct)
    {
        log.LogInformation("Login attempt tenant={TenantId} email={Email}", tenantId, email);

        // Hash = SHA-512(UTF8($"{password}:{pepper}"))
        var expected = hasher.Hash(password, Guid.Empty); // tenant ignored in this hasher

        var db = await users.LoginByHashAsync(tenantId, email, expected, ct);
        if (db is null || !db.Ok || db.UserId is null)
        {
            log.LogWarning("Login failed tenant={TenantId} email={Email} error={Error}", tenantId, email, db?.Error);
            return null;
        }

        var display = db.DisplayName ?? string.Empty;
        var jwt = tokens.Issue(db.UserId.Value, tenantId, db.Email, display, db.Roles, db.Permissions);

        log.LogInformation("Login success tenant={TenantId} userId={UserId} roles={RoleCount} perms={PermCount}",
                           tenantId, db.UserId, db.Roles.Length, db.Permissions.Length);

        return (jwt, db.UserId.Value, display, db.Roles, db.Permissions);
    }

    public async Task<CreateUserResult> CreateUserAsync(
        Guid tenantId, string email, string displayName, string password, string roleCode, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(email)) throw new ArgumentException("email required", nameof(email));
        if (string.IsNullOrWhiteSpace(password)) throw new ArgumentException("password required", nameof(password));
        if (string.IsNullOrWhiteSpace(roleCode)) throw new IdentityValidationException("role_required");

        var normEmail = email.Trim().ToLowerInvariant();
        var normName = (displayName ?? string.Empty).Trim();
        var code = roleCode.Trim();

        log.LogInformation("CreateUser attempt tenant={TenantId} email={Email} role={RoleCode}",
                           tenantId, normEmail, code);

        var hash = hasher.Hash(password, Guid.Empty); // SHA-512(UTF8($"{password}:{pepper}"))

        try
        {
            var userId = await users.CreateUserWithRoleAsync(tenantId, normEmail, normName, hash, code, ct);
            var finalName = string.IsNullOrWhiteSpace(normName) ? normEmail : normName;

            log.LogInformation("CreateUser success tenant={TenantId} userId={UserId} role={RoleCode}",
                               tenantId, userId, code);

            return new CreateUserResult(userId, normEmail, finalName);
        }
        catch (SqlException ex) when (ex.Number == 50001)
        {
            throw new IdentityValidationException("role_not_found", ex);
        }
        catch (SqlException ex) when (ex.Number is 2627 or 2601)
        {
            throw new IdentityConflictException("email_in_use", ex);
        }
    }

}

/// <summary>Thrown when a create/assign operation violates a uniqueness rule (e.g., email already in use).</summary>
public sealed class IdentityConflictException : Exception
{
    public string Code { get; }
    public IdentityConflictException(string code, Exception? inner = null) : base(code, inner) => Code = code;
}

public sealed class IdentityValidationException : Exception
{
    public string Code { get; }
    public IdentityValidationException(string code, Exception? inner = null) : base(code, inner) => Code = code;
}