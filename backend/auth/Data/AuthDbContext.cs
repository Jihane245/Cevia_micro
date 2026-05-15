using AuthService.Models;
using Microsoft.EntityFrameworkCore;

namespace AuthService.Data;

public class AuthDbContext : DbContext
{
    public AuthDbContext(DbContextOptions<AuthDbContext> options) : base(options) { }

    public DbSet<AuthUser> Users { get; set; }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<AuthUser>()
            .HasIndex(u => u.Email)
            .IsUnique();

        modelBuilder.Entity<AuthUser>()
            .Property(u => u.IsActif)
            .HasDefaultValue(true);

        modelBuilder.Entity<AuthUser>()
            .Property(u => u.Role)
            .HasDefaultValue("Candidat");
    }
}