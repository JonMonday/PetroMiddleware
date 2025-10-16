using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.DependencyInjection;

namespace PetroMiddleware.Shared.Auth;

public static class AuthPolicies
{
    /// <summary>
    /// Contribute authorization policies that require a "perm" claim with exact value.
    /// Note: This only configures AuthorizationOptions. web projects must still call AddAuthorization() and UseAuthorization().
    /// </summary>
    public static IServiceCollection AddPermissionPolicies(this IServiceCollection services, params string[] permissions)
    {
        // Configure AuthorizationOptions regardless of host type
        services.AddOptions<AuthorizationOptions>()
                .Configure(options =>
                {
                    foreach (var p in permissions)
                        options.AddPolicy(p, policy => policy.RequireClaim("perm", p));
                });

        return services;
    }
}
