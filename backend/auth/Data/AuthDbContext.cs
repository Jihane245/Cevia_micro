using Microsoft.EntityFrameworkCore;

namespace AuthService.Data;

// ─── Enums identiques au monolithe ──────────────────────────────────────────
public enum RoleUtilisateur { Candidat, Admin }

// ─── Model User — même structure que le monolithe ───────────────────────────
// Pointe vers la table "Users" de la DB commune "smartcv"
public class User
{
    public int Id { get; set; }
    public string Nom { get; set; } = string.Empty;
    public string Prenom { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
    public bool IsActif { get; set; } = true;
    public RoleUtilisateur Role { get; set; } = RoleUtilisateur.Candidat;
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    // Pas de navigation properties ici
    // Le Auth Service n'a besoin que des données d'authentification
}

// ─── DbContext ───────────────────────────────────────────────────────────────
public class AuthDbContext : DbContext
{
    public AuthDbContext(DbContextOptions<AuthDbContext> options) : base(options) { }

    // Accès uniquement à la table Users de la DB commune
    public DbSet<User> Users { get; set; }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<User>(entity =>
        {
            // Pointe vers la MÊME table "Users" créée par le monolithe
            entity.ToTable("Users");
            entity.HasKey(u => u.Id);
            entity.HasIndex(u => u.Email).IsUnique();
            entity.Property(u => u.Nom).HasMaxLength(100).IsRequired();
            entity.Property(u => u.Prenom).HasMaxLength(100).IsRequired();
            entity.Property(u => u.Email).IsRequired();
            entity.Property(u => u.PasswordHash).IsRequired();
            entity.Property(u => u.IsActif).HasDefaultValue(true);
            entity.Property(u => u.Role)
                  .HasConversion<string>()
                  .HasDefaultValue(RoleUtilisateur.Candidat);
        });
    }
}