using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;

namespace IdentitySvc.Services;

public interface IPasswordHasher
{
    byte[] Hash(string password, Guid tenantId);
}

public sealed class Sha512PasswordHasher(IOptions<SecurityOptions> opt) : IPasswordHasher
{
    private readonly string _pepper = opt.Value.Pepper;

    public byte[] Hash(string password, Guid tenantId)
    {
        using var sha = SHA512.Create();
        var bytes = Encoding.UTF8.GetBytes($"{password}:{tenantId:D}:{_pepper}");
        return sha.ComputeHash(bytes);
    }
}