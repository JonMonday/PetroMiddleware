namespace IdentitySvc.Services;

public sealed class AuthOptions
{
    public string Issuer { get; set; } = "";
    public string? Audience { get; set; }
    public string Key { get; set; } = ""; // HMAC secret
    public int ExpireHours { get; set; } = 8;
}

public sealed class SecurityOptions
{
    public string Pepper { get; set; } = "dev-pepper-change-me";
}
