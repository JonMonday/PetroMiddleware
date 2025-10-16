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

    public static Guid GetUserId(this ClaimsPrincipal user)
    {
        // Try standard NameIdentifier (sub fallback for some tokens)
        var claim = user.FindFirst(ClaimTypes.NameIdentifier) ?? user.FindFirst("sub");
        if (claim is null)
            throw new InvalidOperationException("Missing user id claim");
        return Guid.Parse(claim.Value);
    }

    public static bool IsPlatform(this ClaimsPrincipal user) => user.IsInRole("PlatformAdmin");
}
