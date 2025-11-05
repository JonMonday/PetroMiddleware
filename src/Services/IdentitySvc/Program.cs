using IdentitySvc.Services;
using IdentitySvc.Storage;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi.Models;
using PetroMiddleware.Shared.Auth;
using PetroMiddleware.Shared.SqlServer;
using Serilog;
using Serilog.Context;
using System.Security.Claims;
using System.Text;

var builder = WebApplication.CreateBuilder(args);

// ---- Serilog (console + files from appsettings) ----
Log.Logger = new LoggerConfiguration()
    .ReadFrom.Configuration(builder.Configuration)
    .WriteTo.Console()
    .CreateLogger();
builder.Host.UseSerilog();

// ---- MVC controllers ----
builder.Services.AddControllers()
    .AddJsonOptions(o => { /* any JSON options */ });

// ---- Swagger ----
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(c =>
{
    c.SwaggerDoc("v1", new OpenApiInfo { Title = "Identity API", Version = "v1" });
    // Optional: so you can try auth-protected actions from Swagger later
    c.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme
    {
        In = ParameterLocation.Header,
        Name = "Authorization",
        Type = SecuritySchemeType.Http,
        Scheme = "bearer",
        BearerFormat = "JWT",
        Description = "Enter: Bearer {your JWT}"
    });
    c.AddSecurityRequirement(new OpenApiSecurityRequirement {
        {
            new OpenApiSecurityScheme { Reference = new OpenApiReference {
                Type = ReferenceType.SecurityScheme, Id = "Bearer" } },
            Array.Empty<string>()
        }
    });
});

// ---- SQL / RLS factory ----
builder.Services.AddSingleton<ISqlConnFactory>(
    _ => new TenantSqlConnectionFactory(builder.Configuration.GetConnectionString("Sql")!));

// ---- Options (JWT + password pepper) ----
builder.Services.Configure<AuthOptions>(builder.Configuration.GetSection("Jwt"));
builder.Services.Configure<SecurityOptions>(builder.Configuration.GetSection("Security"));

// ---- DI: services & repositories ----
builder.Services.AddSingleton<IPasswordHasher, Sha512PasswordHasher>();
builder.Services.AddSingleton<ITokenService, JwtTokenService>();
builder.Services.AddScoped<IUserRepository, UserRepository>();
builder.Services.AddScoped<IRoleRepository, RoleRepository>();
builder.Services.AddScoped<ITenantProvisioningRepository, TenantProvisioningRepository>();
builder.Services.AddScoped<IIdentityService, IdentityService>();

// (Optional) If you later add protected endpoints in this service:
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(o =>
    {
        o.TokenValidationParameters = new()
        {
            ValidateIssuer = true,
            ValidIssuer = builder.Configuration["Jwt:Issuer"],
            ValidateAudience = false, // set true if you add Jwt:Audience
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(
                Encoding.UTF8.GetBytes(builder.Configuration["Jwt:Key"]!)
            ),
            ClockSkew = TimeSpan.FromSeconds(30),     // friendlier in distributed setups
            NameClaimType = ClaimTypes.Name,
            RoleClaimType = ClaimTypes.Role
        };
    });

builder.Services.AddAuthorization();
builder.Services.AddDynamicPermissionPolicies();
builder.Services.AddOnboardPlatformPolicy(builder.Configuration); 

var app = builder.Build();

// ---- Correlation Id + structured logging enrichers ----
app.Use(async (ctx, next) =>
{
    var cid = ctx.Request.Headers.TryGetValue("X-Correlation-Id", out var v) && !string.IsNullOrWhiteSpace(v)
        ? v.ToString() : Guid.NewGuid().ToString("n");
    ctx.Response.Headers["X-Correlation-Id"] = cid;
    using (LogContext.PushProperty("CorrelationId", cid))
        await next();
});

app.UseSerilogRequestLogging();

// ---- Swagger (NOTE the /auth prefix for gateway) ----
app.UseSwagger();
app.UseSwaggerUI(c =>
{
    c.SwaggerEndpoint("v1/swagger.json", "Identity API v1");
    c.RoutePrefix = "swagger";
});

app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

app.MapControllers();

// Simple health check
// app.MapGet("/health", () => Results.Ok(new { ok = true, svc = "Identity" }));

Log.Information("IdentitySvc started");
app.Run();
