using System.ComponentModel.DataAnnotations;

namespace IdentitySvc.Models;

public sealed class OnboardRequest
{
    [Required, MinLength(2)] public string TenantName { get; set; } = "";
    [Required, EmailAddress] public string AdminEmail { get; set; } = "";
    [Required, MinLength(8)] public string AdminPassword { get; set; } = "";
    [Required, MinLength(2)] public string AdminDisplayName { get; set; } = "";
}

public sealed class OnboardResponse
{
    public Guid TenantId { get; set; }
    public Guid AdminUserId { get; set; }
}

public sealed class LoginRequest
{
    [Required] public Guid TenantId { get; set; }
    [Required, EmailAddress] public string Email { get; set; } = "";
    [Required] public string Password { get; set; } = "";
}

public sealed class LoginResponse
{
    public string AccessToken { get; set; } = "";
    public Guid UserId { get; set; }
    public string DisplayName { get; set; } = "";
    public string Email { get; set; } = "";
    public string[] Roles { get; set; } = Array.Empty<string>();
    public string[] Permissions { get; set; } = Array.Empty<string>();
}
