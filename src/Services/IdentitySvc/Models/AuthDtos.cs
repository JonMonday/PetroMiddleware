using System.ComponentModel.DataAnnotations;

namespace IdentitySvc.Models;

/// <summary>
/// Create a new tenant with an initial admin user.
/// </summary>
public sealed class OnboardRequest
{
    [Required, MinLength(2)]
    public string TenantName { get; set; } = "";

    [Required, EmailAddress]
    public string AdminEmail { get; set; } = "";

    [Required, MinLength(8)]
    public string AdminPassword { get; set; } = "";

    [Required, MinLength(2)]
    public string AdminDisplayName { get; set; } = "";
}

public sealed class OnboardResponse
{
    public Guid TenantId { get; set; }
    public Guid AdminUserId { get; set; }
}

/// <summary>
/// Obtain an access token for an existing user in a tenant.
/// </summary>
public sealed class LoginRequest
{
    [Required]
    public Guid TenantId { get; set; }

    [Required, EmailAddress]
    public string Email { get; set; } = "";

    [Required]
    public string Password { get; set; } = "";
}

public sealed record LoginDbResult(
    bool Ok,
    string? Error,
    Guid? UserId,
    string? DisplayName,
    string Email,
    bool? MustChangePassword,
    string[] Roles,
    string[] Permissions
);

public sealed class LoginResponse
{
    public string AccessToken { get; set; } = "";
    public DateTime ExpiresAtUtc { get; set; } 
    public Guid UserId { get; set; }
    public string DisplayName { get; set; } = "";
    public string Email { get; set; } = "";
    public string[] Roles { get; set; } = Array.Empty<string>();
    public string[] Permissions { get; set; } = Array.Empty<string>();
    public string? RefreshToken { get; set; }
}

public sealed class CreateUserRequest
{
    [Required, EmailAddress]
    public string Email { get; init; } = default!;

    public string DisplayName { get; init; } = string.Empty;

    [Required]
    public string Password { get; init; } = default!;

    [Required]
    public string RoleCode { get; init; } = default!;
}

public sealed class CreateUserResponse
{
    public Guid UserId { get; init; }
    public string Email { get; init; } = default!;
    public string DisplayName { get; init; } = default!;
}

/// <summary>
/// Rotate access token using a refresh token. We allow it to come from body or cookie.
/// </summary>
public sealed class RefreshRequest
{
    // If omitted, controller can read from cookie (e.g., "rt")
    [MinLength(20)]
    public string? RefreshToken { get; set; }
}

public sealed class RefreshResponse
{
    public string AccessToken { get; set; } = "";
    public DateTime ExpiresAtUtc { get; set; }
    public string RefreshToken { get; set; } = ""; 
}

/// <summary>
/// Change own password (authenticated user).
/// </summary>
public sealed class ChangePasswordRequest
{
    [Required]
    public string CurrentPassword { get; set; } = "";

    [Required, MinLength(8)]
    public string NewPassword { get; set; } = "";
}

/// <summary>
/// Begin password reset (send email/code).
/// </summary>
public sealed class ForgotPasswordRequest
{
    [Required, EmailAddress]
    public string Email { get; set; } = "";
}

/// <summary>
/// Complete password reset using a one-time token/code.
/// </summary>
public sealed class ResetPasswordRequest
{
    [Required]
    public string ResetToken { get; set; } = "";

    [Required, MinLength(8)]
    public string NewPassword { get; set; } = "";
}

/// <summary>
/// Optional typed response for /auth/me
/// </summary>
public sealed class MeResponse
{
    public Guid UserId { get; set; }
    public Guid TenantId { get; set; }
    public string Email { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string[] Roles { get; set; } = Array.Empty<string>();
    public string[] Permissions { get; set; } = Array.Empty<string>();
    public DateTime NotBeforeUtc { get; set; }
    public DateTime ExpiresAtUtc { get; set; }
}
