using System.Security.Claims;

namespace PetroMiddleware.Shared.Auth;

public static class ClaimsPrincipalExtensions
{
    public static Guid GetTenantId(this ClaimsPrincipal user)
    {
        var value = user.FindFirst("tenant_id")?.Value;
        if (string.IsNullOrWhiteSpace(value))
            throw new InvalidOperationException("Missing tenant_id claim");
        return Guid.Parse(value);
    }

    public static bool TryGetTenantId(this ClaimsPrincipal user, out Guid tenantId)
    {
        tenantId = default;
        var v = user.FindFirst("tenant_id")?.Value;
        return Guid.TryParse(v, out tenantId);
    }

    public static Guid GetUserId(this ClaimsPrincipal user)
    {
        var claim = user.FindFirst(ClaimTypes.NameIdentifier) ?? user.FindFirst("sub");
        if (claim is null)
            throw new InvalidOperationException("Missing user id claim");
        return Guid.Parse(claim.Value);
    }

    public static bool TryGetUserId(this ClaimsPrincipal user, out Guid userId)
    {
        userId = default;
        var c = user.FindFirst(ClaimTypes.NameIdentifier) ?? user.FindFirst("sub");
        return c is not null && Guid.TryParse(c.Value, out userId);
    }

    public static bool HasPerm(this ClaimsPrincipal user, string perm) =>
        user.HasClaim("perm", perm);

    public static bool HasAnyPerm(this ClaimsPrincipal user, params string[] perms) =>
        perms.Any(p => user.HasClaim("perm", p));

    public static string? GetEmail(this ClaimsPrincipal user) =>
        user.FindFirst(ClaimTypes.Email)?.Value;

    public static string? GetDisplayName(this ClaimsPrincipal user) =>
        user.FindFirst(ClaimTypes.Name)?.Value;

    public static bool IsPlatform(this ClaimsPrincipal user) =>
        user.IsInRole("PlatformAdmin");
}
