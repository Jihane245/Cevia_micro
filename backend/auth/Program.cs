using AuthService.Data;
using AuthService.Middleware;
using AuthService.Models;
using AuthService.Services;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Scalar.AspNetCore;
using System.Security.Claims;

var builder = WebApplication.CreateBuilder(args);

// ─── DB ─────────────────────────────────────────────────────────────────────────

builder.Services.AddDbContext<AuthDbContext>(options =>
    options.UseNpgsql(builder.Configuration.GetConnectionString("DefaultConnection")));

// ─── Services ────────────────────────────────────────────────────────────────────

builder.Services.AddHttpClient<KeycloakAdminService>();
builder.Services.AddScoped<KeycloakAdminService>();

// ─── Auth Keycloak ───────────────────────────────────────────────────────────────

var keycloakConfig = builder.Configuration.GetSection("Keycloak");

builder.Services.AddAuthentication(options =>
{
    options.DefaultScheme          = CookieAuthenticationDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = OpenIdConnectDefaults.AuthenticationScheme;
})
.AddCookie(options =>
{
    options.Cookie.SameSite    = SameSiteMode.Lax;
    options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
    options.Cookie.Name        = "smartcv.auth";
})
.AddOpenIdConnect(OpenIdConnectDefaults.AuthenticationScheme, options =>
{
    options.BackchannelHttpHandler = new HostRewritingHandler("localhost:8080", "keycloak:8080");
    options.Authority              = keycloakConfig["Authority"];
    options.MetadataAddress        = keycloakConfig["MetadataAddress"];
    options.ClientId               = keycloakConfig["ClientId"];
    options.ClientSecret           = keycloakConfig["ClientSecret"];
    options.ResponseType           = OpenIdConnectResponseType.Code;
    options.SaveTokens             = true;
    options.RequireHttpsMetadata   = false;
    options.CallbackPath           = "/signin-oidc";
    options.SignedOutCallbackPath  = "/signout-callback-oidc";
    options.GetClaimsFromUserInfoEndpoint = true;
    options.MapInboundClaims       = false;
    options.PushedAuthorizationBehavior = PushedAuthorizationBehavior.Disable;

    options.Scope.Clear();
    options.Scope.Add("openid");
    options.Scope.Add("profile");
    options.Scope.Add("email");

    options.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuer    = false,
        ValidIssuer       = keycloakConfig["Authority"],
        ValidateAudience  = true,
        ValidAudience     = keycloakConfig["ClientId"],
        ValidateLifetime  = true,
        ClockSkew         = TimeSpan.Zero,
        NameClaimType     = "preferred_username",
        RoleClaimType     = "roles"
    };

    options.Events = new OpenIdConnectEvents
    {
        OnTokenValidated = async ctx =>
        {
            var email = ctx.Principal?.FindFirstValue("email");
            if (string.IsNullOrEmpty(email)) return;

            using var scope = ctx.HttpContext.RequestServices.CreateScope();
            var db          = scope.ServiceProvider.GetRequiredService<AuthDbContext>();

            var user = await db.Users.FirstOrDefaultAsync(u => u.Email == email);
            if (user == null)
            {
                db.Users.Add(new AuthUser
                {
                    Email  = email,
                    Nom    = ctx.Principal?.FindFirstValue("family_name") ?? "Unknown",
                    Prenom = ctx.Principal?.FindFirstValue("given_name")  ?? "Unknown",
                    Role   = "Candidat"
                });
                await db.SaveChangesAsync();
            }
        },

        OnRedirectToIdentityProviderForSignOut = async ctx =>
        {
            var idToken = await ctx.HttpContext.GetTokenAsync("id_token");
            ctx.ProtocolMessage.PostLogoutRedirectUri = "http://localhost/connexion";
            if (!string.IsNullOrEmpty(idToken))
                ctx.ProtocolMessage.IdTokenHint = idToken;
        },

        OnRemoteFailure = ctx =>
        {
            ctx.Response.Redirect("/api/auth/error?message=" +
                Uri.EscapeDataString(ctx.Failure?.Message ?? "unknown"));
            ctx.HandleResponse();
            return Task.CompletedTask;
        }
    };
});

builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("Admin", policy => policy.RequireRole("admin"));
    options.AddPolicy("User",  policy => policy.RequireRole("user", "admin"));
});

// ─── CORS ────────────────────────────────────────────────────────────────────────

builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy =>
    {
        policy.WithOrigins(
                "http://localhost",
                "http://localhost:80",
                "http://localhost:4200"
              )
              .AllowAnyHeader()
              .AllowAnyMethod()
              .AllowCredentials();
    });
});

// ─── Swagger / Scalar ────────────────────────────────────────────────────────────

builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddOpenApi();

var app = builder.Build();

// ─── Migrations auto au démarrage ────────────────────────────────────────────────

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();
    db.Database.Migrate();
}

// ─── Pipeline ────────────────────────────────────────────────────────────────────

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
    app.MapScalarApiReference();
}

app.UseCors();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
app.MapGet("/", () => Results.Ok("Auth Service running"));

app.Run();