using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace PetroMiddleware.Shared.Auth;

public static class AuthPolicies
{
    // (existing) registers static, exact-match "perm" policies
    public static IServiceCollection AddPermissionPolicies(this IServiceCollection services, params string[] permissions)
    {
        services.AddOptions<AuthorizationOptions>().Configure(options =>
        {
            foreach (var p in permissions)
                options.AddPolicy(p, policy => policy.RequireClaim("perm", p));
        });
        return services;
    }

    // NEW: dynamic policies — any [Authorize(Policy="perm:XYZ")] is created on the fly
    public static IServiceCollection AddDynamicPermissionPolicies(this IServiceCollection services)
    {
        services.AddSingleton<IAuthorizationPolicyProvider, DynamicPermissionPolicyProvider>();
        services.AddSingleton<IAuthorizationHandler, HasPermissionHandler>();
        return services;
    }

    // NEW: composite gate for onboarding (admin tenant + specific perm)
    public static IServiceCollection AddOnboardPlatformPolicy(this IServiceCollection services, IConfiguration cfg)
    {
        services.AddOptions<AuthorizationOptions>().Configure(options =>
        {
            options.AddPolicy("onboard:platform", policy => policy.RequireAssertion(ctx =>
            {
                var adminTid = cfg["Provisioning:AdminTenantId"];
                var userTid = ctx.User.FindFirst("tenant_id")?.Value;
                var hasPerm = ctx.User.Claims.Any(c => c.Type == "perm" &&
                                   c.Value.Equals("perm:TENANT_ONBOARD_PLATFORM", StringComparison.OrdinalIgnoreCase));
                return !string.IsNullOrWhiteSpace(adminTid) && userTid == adminTid && hasPerm;
            }));
        });
        return services;
    }
}
