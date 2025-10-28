using Microsoft.AspNetCore.Mvc;
using IdentitySvc.Models;
using IdentitySvc.Services;
using IdentitySvc.Storage;
using Microsoft.AspNetCore.Authorization;

namespace IdentitySvc.Controllers;

[ApiController]
[Route("auth")]
public sealed class AuthController(ILogger<AuthController> log, IIdentityService identity) : ControllerBase
{
    [HttpGet("health")]
    public IActionResult Health() => Ok(new { ok = true, svc = "Identity" });

    [Authorize]
    [HttpGet("me")]
    public IActionResult Me()
    {
        var claims = User.Claims.Select(c => new { c.Type, c.Value });
        return Ok(new
        {
            userId = User.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value,
            tenantId = User.FindFirst("tenant_id")?.Value,
            name = User.Identity?.Name,
            claims
        });
    }

    [Authorize]
    [HttpPost("onboard")]
    public async Task<IActionResult> Onboard([FromBody] OnboardRequest req, CancellationToken ct)
    {
        if (!ModelState.IsValid)
        {
            log.LogWarning("Onboard invalid model {@Errors}", ModelState);
            return ValidationProblem(ModelState);
        }

        log.LogInformation("Onboard requested tenant={Tenant} admin={Email}", req.TenantName, req.AdminEmail);

        var (tenantId, adminUserId) = await identity.OnboardAsync(
            req.TenantName, req.AdminEmail, req.AdminPassword, req.AdminDisplayName, ct);

        return Ok(new OnboardResponse { TenantId = tenantId, AdminUserId = adminUserId });
    }

    [HttpPost("login")]
    public async Task<IActionResult> Login([FromBody] LoginRequest req, CancellationToken ct)
    {
        if (!ModelState.IsValid)
        {
            log.LogWarning("Login invalid model {@Errors}", ModelState);
            return ValidationProblem(ModelState);
        }

        var result = await identity.LoginAsync(req.TenantId, req.Email, req.Password, ct);
        if (result is null)
        {
            log.LogWarning("Login unauthorized tenant={TenantId} email={Email}", req.TenantId, req.Email);
            return Unauthorized(new { error = "invalid_credentials" });
        }

        var (jwt, userId, displayName, roles, perms) = result.Value;
        log.LogInformation("Login issued token tenant={TenantId} userId={UserId}", req.TenantId, userId);

        return Ok(new LoginResponse
        {
            AccessToken = jwt,
            UserId = userId,
            DisplayName = displayName,
            Email = req.Email,
            Roles = roles,
            Permissions = perms
        });
    }
}
