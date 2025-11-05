using IdentitySvc.Models;
using IdentitySvc.Services;
using IdentitySvc.Storage;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using System.Collections.Generic;
using System.Security.Claims;

namespace IdentitySvc.Controllers;

// dotnet run --project src\Services\IdentitySvc\IdentitySvc.csproj --urls http://localhost:5011

[ApiController]
[Route("api/v1/identity")]
public sealed class AuthController(ILogger<AuthController> log, IIdentityService identity) : ControllerBase
{
    [HttpGet("health")]
    public IActionResult Health() => Ok(new { ok = true, svc = "Identity" });

    [Authorize]
    [HttpGet("me")]
    public IActionResult Me()
    {
        var roles = User.Claims.Where(c => c.Type == ClaimTypes.Role).Select(c => c.Value).ToArray();
        var perms = User.Claims.Where(c => c.Type == "perm").Select(c => c.Value).ToArray();
        return Ok(new
        {
            userId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst("sub")?.Value,
            tenantId = User.FindFirst("tenant_id")?.Value,
            name = User.Identity?.Name,
            email = User.FindFirst(ClaimTypes.Email)?.Value,
            roles,
            perms
        });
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

    [HttpPost("create-user")]
    [Authorize(Policy = "perm:USER_MANAGE")]
    public async Task<IActionResult> Create([FromBody] CreateUserRequest req, CancellationToken ct)
    {
        if (!ModelState.IsValid || string.IsNullOrWhiteSpace(req.Email) || string.IsNullOrWhiteSpace(req.Password))
            return ValidationProblem(ModelState);

        var tenantId = Guid.Parse(User.FindFirst("tenant_id")!.Value);

        try
        {
            var result = await identity.CreateUserAsync(tenantId, req.Email, req.DisplayName ?? "", req.Password, req.RoleCode, ct);

            return Created($"/api/v1/identity/users/{result.UserId}", new CreateUserResponse
            {
                UserId = result.UserId,
                Email = result.Email,
                DisplayName = result.DisplayName
            });
        }
        catch (IdentityConflictException ice) when (ice.Code == "email_in_use")
        {
            return Conflict(new { error = ice.Code, field = "email" });
        }
        catch (Exception ex)
        {
            log.LogError(ex, "user_create_failed tenant={TenantId} email={Email}", tenantId, req.Email);
            return Problem(statusCode: 500, title: "user_create_failed");
        }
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

}
