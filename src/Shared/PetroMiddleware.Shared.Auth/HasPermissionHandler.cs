using Microsoft.AspNetCore.Authorization;

namespace PetroMiddleware.Shared.Auth;

public sealed class HasPermissionHandler : AuthorizationHandler<HasPermissionRequirement>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext ctx, HasPermissionRequirement req)
    {
        var ok = ctx.User.Claims.Any(c => c.Type == ClaimTypesEx.Permission &&
                                          string.Equals(c.Value, req.PolicyName, StringComparison.OrdinalIgnoreCase));
        if (ok) ctx.Succeed(req);
        return Task.CompletedTask;
    }
}
