using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;

namespace PetroMiddleware.Shared.Auth;

public sealed class DynamicPermissionPolicyProvider : IAuthorizationPolicyProvider
{
    private readonly DefaultAuthorizationPolicyProvider _fallback;
    public DynamicPermissionPolicyProvider(IOptions<AuthorizationOptions> opts)
        => _fallback = new DefaultAuthorizationPolicyProvider(opts);

    public Task<AuthorizationPolicy> GetDefaultPolicyAsync() => _fallback.GetDefaultPolicyAsync();
    public Task<AuthorizationPolicy?> GetFallbackPolicyAsync() => _fallback.GetFallbackPolicyAsync();

    public Task<AuthorizationPolicy?> GetPolicyAsync(string policyName)
    {
        // Auto-create any policy that starts with "perm:"
        if (policyName.StartsWith("perm:", StringComparison.OrdinalIgnoreCase))
        {
            var policy = new AuthorizationPolicyBuilder()
                .AddRequirements(new HasPermissionRequirement(policyName))
                .Build();
            return Task.FromResult<AuthorizationPolicy?>(policy);
        }
        return _fallback.GetPolicyAsync(policyName);
    }
}
