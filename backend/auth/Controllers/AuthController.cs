using AuthService.Data;
using AuthService.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using System.Security.Claims;

namespace AuthService.Controllers;

[ApiController]
[Route("api/auth")]
public class AuthController : ControllerBase
{
    private readonly KeycloakAdminService _keycloakAdmin;
    private readonly AuthDbContext _db;

    private static readonly HashSet<string> AllowedOrigins =
        new(StringComparer.OrdinalIgnoreCase)
        {
            "http://localhost",
            "http://localhost:80",
            "http://localhost:4200"
        };

    public AuthController(KeycloakAdminService keycloakAdmin, AuthDbContext db)
    {
        _keycloakAdmin = keycloakAdmin;
        _db            = db;
    }

    // ─── Login ──────────────────────────────────────────────────────────────────

    [HttpGet("login")]
    public IActionResult Login(string returnUrl = "/")
    {
        return Challenge(
            new AuthenticationProperties { RedirectUri = returnUrl },
            OpenIdConnectDefaults.AuthenticationScheme
        );
    }

    // ─── Logout ─────────────────────────────────────────────────────────────────

    [HttpPost("logout")]
    [Authorize]
    public IActionResult Logout()
    {
        var origin = Request.Headers.Origin.ToString();
        if (!string.IsNullOrWhiteSpace(origin) && !AllowedOrigins.Contains(origin))
            return Forbid();

        var referer = Request.Headers.Referer.ToString();
        if (string.IsNullOrWhiteSpace(origin) &&
            !string.IsNullOrWhiteSpace(referer) &&
            !AllowedOrigins.Any(o => referer.StartsWith(o + "/", StringComparison.OrdinalIgnoreCase)))
            return Forbid();

        return SignOut(
            new AuthenticationProperties { RedirectUri = "http://localhost/connexion" },
            CookieAuthenticationDefaults.AuthenticationScheme,
            OpenIdConnectDefaults.AuthenticationScheme
        );
    }

    // ─── Me ─────────────────────────────────────────────────────────────────────

    [HttpGet("me")]
    [Authorize]
    public async Task<IActionResult> Me()
    {
        var email = User.FindFirst("email")?.Value
                 ?? User.FindFirst(ClaimTypes.Email)?.Value;

        if (string.IsNullOrEmpty(email))
            return Unauthorized();

        var user = await _db.Users.FirstOrDefaultAsync(u => u.Email == email);
        if (user == null) return Unauthorized();

        return Ok(new
        {
            user.Id,
            user.Email,
            user.Nom,
            user.Prenom,
            user.Role,
            user.IsActif,
            user.CreatedAt
        });
    }

    // ─── Token — retourne le JWT au frontend ─────────────────────────────────────

    [HttpGet("token")]
    [Authorize]
    public async Task<IActionResult> GetToken()
    {
        var accessToken = await HttpContext.GetTokenAsync("access_token");
        var idToken     = await HttpContext.GetTokenAsync("id_token");

        if (string.IsNullOrEmpty(accessToken))
            return Unauthorized(new { message = "Token non disponible" });

        return Ok(new
        {
            AccessToken = accessToken,
            IdToken     = idToken,
            TokenType   = "Bearer",
            ExpiresAt   = DateTime.UtcNow.AddHours(1)
        });
    }

    // ─── Status ─────────────────────────────────────────────────────────────────

    [HttpGet("status")]
    [AllowAnonymous]
    public IActionResult Status()
    {
        return Ok(new
        {
            IsAuthenticated   = User.Identity?.IsAuthenticated ?? false,
            Email             = User.FindFirst("email")?.Value
                             ?? User.FindFirst(ClaimTypes.Email)?.Value,
            PreferredUsername = User.FindFirst("preferred_username")?.Value,
            Name              = User.FindFirst("name")?.Value,
            GivenName         = User.FindFirst(ClaimTypes.GivenName)?.Value
                             ?? User.FindFirst("given_name")?.Value,
            Surname           = User.FindFirst(ClaimTypes.Surname)?.Value
                             ?? User.FindFirst("family_name")?.Value
        });
    }

    // ─── Forgot Password ─────────────────────────────────────────────────────────

    public class ForgotPasswordRequest
    {
        public string Email { get; set; } = string.Empty;
    }

    [HttpPost("forgot-password")]
    public async Task<IActionResult> ForgotPassword([FromBody] ForgotPasswordRequest request)
    {
        if (string.IsNullOrEmpty(request.Email))
            return BadRequest("Email requis");

        try
        {
            await _keycloakAdmin.SendUpdatePasswordEmailAsync(request.Email);
        }
        catch { /* sécurité : pas de différence de réponse */ }

        return Ok(new { message = "Si cet email existe, un lien de réinitialisation a été envoyé" });
    }

    // ─── Error ──────────────────────────────────────────────────────────────────

    [HttpGet("error")]
    public IActionResult Error([FromQuery] string message)
    {
        return BadRequest(new { error = message });
    }
}