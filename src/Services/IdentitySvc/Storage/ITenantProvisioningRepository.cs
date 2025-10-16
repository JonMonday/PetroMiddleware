namespace IdentitySvc.Storage
{
    public interface ITenantProvisioningRepository
    {
        Task<(Guid TenantId, Guid AdminUserId)> OnboardAsync(string tenantName, string adminEmail, byte[] tempPwdHash, string adminName, CancellationToken ct);
    }
}
