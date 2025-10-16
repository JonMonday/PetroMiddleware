namespace IdentitySvc.Services;

public interface ITokenService
{
    string Issue(Guid userId, Guid tenantId, string email, string name, IEnumerable<string> roles, IEnumerable<string> perms);
}
