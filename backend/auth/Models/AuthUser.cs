using System.ComponentModel.DataAnnotations;

namespace AuthService.Models;

public class AuthUser
{
    [Key]
    public int Id { get; set; }

    [Required]
    public string Email { get; set; } = string.Empty;

    public string Nom { get; set; } = string.Empty;

    public string Prenom { get; set; } = string.Empty;

    public bool IsActif { get; set; } = true;

    public string Role { get; set; } = "Candidat";

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}