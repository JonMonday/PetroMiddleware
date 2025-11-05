namespace IdentitySvc.Storage
{
    public sealed record CreateUserResult(Guid UserId, string Email, string DisplayName);
    public interface IIdentityService
    {
        Task<(Guid TenantId, Guid AdminUserId)> OnboardAsync(string tenantName, string adminEmail, string adminPassword, string adminName, CancellationToken ct);
        Task<(string Jwt, Guid UserId, string DisplayName, string[] Roles, string[] Perms)?> LoginAsync(Guid tenantId, string email, string password, CancellationToken ct);
        Task<CreateUserResult> CreateUserAsync(Guid tenantId,string email,string displayName,string password, string roleCodes, CancellationToken ct);
    }
}
