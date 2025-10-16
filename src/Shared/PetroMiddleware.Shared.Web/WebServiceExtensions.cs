using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace PetroMiddleware.Shared.Web;

public static class WebServiceExtensions
{
    // CORS from config: "AllowedOrigins": ["http://localhost:5173", ...]
    public static IServiceCollection AddConfiguredCors(this IServiceCollection services, IConfiguration cfg)
    {
        var origins = cfg.GetSection("AllowedOrigins").Get<string[]>() ?? Array.Empty<string>();
        services.AddCors(o => o.AddDefaultPolicy(p => p
            .WithOrigins(origins).AllowAnyHeader().AllowAnyMethod().AllowCredentials()));
        return services;
    }

    // Forwarded headers for reverse-proxy scenarios
    public static IServiceCollection AddForwardedHeadersFromConfig(this IServiceCollection services, IConfiguration cfg)
    {
        services.Configure<ForwardedHeadersOptions>(o =>
        {
            o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
            var proxies = cfg.GetSection("TrustedProxies").Get<string[]>() ?? Array.Empty<string>();
            foreach (var ip in proxies)
                if (System.Net.IPAddress.TryParse(ip, out var addr))
                    o.KnownProxies.Add(addr);
        });
        return services;
    }

    // Optional helper: hash API keys for partition keys/metrics
    public static string Sha256Hex(string input)
    {
        using var sha = SHA256.Create();
        var bytes = sha.ComputeHash(Encoding.UTF8.GetBytes(input));
        var sb = new StringBuilder(bytes.Length * 2);
        foreach (var b in bytes) sb.Append(b.ToString("x2"));
        return sb.ToString();
    }
}