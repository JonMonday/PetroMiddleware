using Microsoft.AspNetCore.Authorization;

namespace PetroMiddleware.Shared.Auth;

public sealed class HasPermissionRequirement(string policyName) : IAuthorizationRequirement
{
    public string PolicyName { get; } = policyName;   // e.g., "perm:USER_MANAGE"
}
