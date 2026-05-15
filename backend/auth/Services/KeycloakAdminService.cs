using System.Text;
using System.Text.Json;

namespace AuthService.Services;

public class KeycloakAdminService
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly IConfiguration _config;

    public KeycloakAdminService(IHttpClientFactory httpClientFactory, IConfiguration config)
    {
        _httpClientFactory = httpClientFactory;
        _config            = config;
    }

    private async Task<string?> GetAdminTokenAsync()
    {
        var client = _httpClientFactory.CreateClient();

        var keycloakBase  = _config["Keycloak:AdminBase"] ?? "http://keycloak:8080";
        var adminUser     = _config["Keycloak:AdminUsername"] ?? "admin";
        var adminPassword = _config["Keycloak:AdminPassword"] ?? "admin";

        var body = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "password",
            ["client_id"]  = "admin-cli",
            ["username"]   = adminUser,
            ["password"]   = adminPassword
        });

        var response = await client.PostAsync(
            $"{keycloakBase}/realms/master/protocol/openid-connect/token",
            body);

        if (!response.IsSuccessStatusCode) return null;

        var json  = await response.Content.ReadAsStringAsync();
        var token = JsonSerializer.Deserialize<JsonElement>(json);
        return token.GetProperty("access_token").GetString();
    }

    public async Task<bool> SendUpdatePasswordEmailAsync(string email)
    {
        var adminToken = await GetAdminTokenAsync();
        if (adminToken == null) return false;

        var client       = _httpClientFactory.CreateClient();
        var keycloakBase = _config["Keycloak:AdminBase"] ?? "http://keycloak:8080";
        var realm        = _config["Keycloak:Realm"]     ?? "smartcv";

        client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", adminToken);

        // Chercher l'user par email
        var searchResp = await client.GetAsync(
            $"{keycloakBase}/admin/realms/{realm}/users?email={Uri.EscapeDataString(email)}");

        if (!searchResp.IsSuccessStatusCode) return false;

        var usersJson = await searchResp.Content.ReadAsStringAsync();
        var users     = JsonSerializer.Deserialize<JsonElement[]>(usersJson);

        if (users == null || users.Length == 0) return true; // sécurité : pas de message d'erreur

        var userId = users[0].GetProperty("id").GetString();

        // Envoyer email de reset
        var actionBody = new StringContent(
            JsonSerializer.Serialize(new[] { "UPDATE_PASSWORD" }),
            Encoding.UTF8,
            "application/json");

        var actionResp = await client.PutAsync(
            $"{keycloakBase}/admin/realms/{realm}/users/{userId}/execute-actions-email",
            actionBody);

        return actionResp.IsSuccessStatusCode;
    }

    public async Task<bool> SetUserEnabledAsync(string email, bool enabled)
    {
        var adminToken = await GetAdminTokenAsync();
        if (adminToken == null) return false;

        var client       = _httpClientFactory.CreateClient();
        var keycloakBase = _config["Keycloak:AdminBase"] ?? "http://keycloak:8080";
        var realm        = _config["Keycloak:Realm"]     ?? "smartcv";

        client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", adminToken);

        var searchResp = await client.GetAsync(
            $"{keycloakBase}/admin/realms/{realm}/users?email={Uri.EscapeDataString(email)}");

        if (!searchResp.IsSuccessStatusCode) return false;

        var usersJson = await searchResp.Content.ReadAsStringAsync();
        var users     = JsonSerializer.Deserialize<JsonElement[]>(usersJson);

        if (users == null || users.Length == 0) return false;

        var userId   = users[0].GetProperty("id").GetString();
        var bodyJson = JsonSerializer.Serialize(new { enabled });

        var updateResp = await client.PutAsync(
            $"{keycloakBase}/admin/realms/{realm}/users/{userId}",
            new StringContent(bodyJson, Encoding.UTF8, "application/json"));

        return updateResp.IsSuccessStatusCode;
    }

    public async Task<bool> DeleteUserAsync(string email)
    {
        var adminToken = await GetAdminTokenAsync();
        if (adminToken == null) return false;

        var client       = _httpClientFactory.CreateClient();
        var keycloakBase = _config["Keycloak:AdminBase"] ?? "http://keycloak:8080";
        var realm        = _config["Keycloak:Realm"]     ?? "smartcv";

        client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", adminToken);

        var searchResp = await client.GetAsync(
            $"{keycloakBase}/admin/realms/{realm}/users?email={Uri.EscapeDataString(email)}");

        if (!searchResp.IsSuccessStatusCode) return false;

        var usersJson = await searchResp.Content.ReadAsStringAsync();
        var users     = JsonSerializer.Deserialize<JsonElement[]>(usersJson);

        if (users == null || users.Length == 0) return false;

        var userId     = users[0].GetProperty("id").GetString();
        var deleteResp = await client.DeleteAsync(
            $"{keycloakBase}/admin/realms/{realm}/users/{userId}");

        return deleteResp.IsSuccessStatusCode;
    }
}