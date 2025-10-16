using PetroMiddleware.Shared.Web;
using Serilog;
using Serilog.Context;
using Microsoft.AspNetCore.Authentication;              // AuthenticateAsync / ChallengeAsync
using Microsoft.AspNetCore.Authentication.JwtBearer;   // JwtBearerDefaults
using Microsoft.IdentityModel.Tokens;                   // SymmetricSecurityKey
using System.Text;

var builder = WebApplication.CreateBuilder(args);

// Serilog
Log.Logger = new LoggerConfiguration()
    .ReadFrom.Configuration(builder.Configuration)
    .WriteTo.Console()
    .CreateLogger();
builder.Host.UseSerilog();

// YARP
builder.Services.AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"));

// CORS + Forwarded headers (shared helpers)
builder.Services.AddConfiguredCors(builder.Configuration);
builder.Services.AddForwardedHeadersFromConfig(builder.Configuration);

// JWT (parse/validate at the edge)
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(o =>
    {
        o.TokenValidationParameters = new()
        {
            ValidateIssuer = true,
            ValidIssuer = builder.Configuration["Jwt:Issuer"],
            ValidateAudience = false,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(
                Encoding.UTF8.GetBytes(builder.Configuration["Jwt:Key"]!))
        };
    });

var app = builder.Build();

// Forwarded headers FIRST
app.UseForwardedHeaders();

// Correlation Id + claims enrichment for logs
app.Use(async (ctx, next) =>
{
    var cid = ctx.Request.Headers.TryGetValue("X-Correlation-Id", out var v) && !string.IsNullOrWhiteSpace(v)
        ? v.ToString()
        : Guid.NewGuid().ToString("n");
    ctx.Response.Headers["X-Correlation-Id"] = cid;

    // If a token is present (or will be after auth), enrich logs with tenant/user
    var tenantId = ctx.User?.FindFirst("tenant_id")?.Value ?? "anon";
    var userId = (ctx.User?.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)
                    ?? ctx.User?.FindFirst("sub"))?.Value ?? "anon";

    using (LogContext.PushProperty("CorrelationId", cid))
    using (LogContext.PushProperty("TenantId", tenantId))
    using (LogContext.PushProperty("UserId", userId))
        await next();
});

app.UseSerilogRequestLogging();
app.UseCors();
app.UseWebSockets();

app.UseAuthentication();

// === Enforce JWT except for /auth/**, /healthz, and CORS preflight (OPTIONS) ===
app.Use(async (ctx, next) =>
{
    var path = ctx.Request.Path;

    // Allow CORS preflight without auth
    if (HttpMethods.IsOptions(ctx.Request.Method))
    {
        await next();
        return;
    }

    // Public endpoints that should work without a token
    var isPublic = path.StartsWithSegments("/auth") || path.Equals("/healthz");
    if (isPublic)
    {
        await next();
        return;
    }

    // Authenticate; if token missing/invalid -> 401
    var result = await ctx.AuthenticateAsync();
    if (!result.Succeeded)
    {
        await ctx.ChallengeAsync(); // 401
        return;
    }

    await next();
});

// Routes
app.MapGet("/", () => Results.Ok(new { ok = true, via = "Gateway" })); // will require JWT now
app.MapGet("/healthz", () => Results.Ok("ok"));                         // public

app.MapReverseProxy(); // all proxied routes now require JWT (except /auth/**)

app.Run();
