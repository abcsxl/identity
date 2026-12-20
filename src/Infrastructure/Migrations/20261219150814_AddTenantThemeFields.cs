using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace abcsxl.identity.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class AddTenantThemeFields : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<int>(
                name: "BorderRadius",
                schema: "identity",
                table: "TenantProfiles",
                type: "integer",
                nullable: false,
                defaultValue: 8);

            migrationBuilder.AddColumn<string>(
                name: "LoginLayout",
                schema: "identity",
                table: "TenantProfiles",
                type: "text",
                nullable: false,
                defaultValue: "card");

            migrationBuilder.AddColumn<string>(
                name: "SurfaceColor",
                schema: "identity",
                table: "TenantProfiles",
                type: "text",
                nullable: false,
                defaultValue: "#ffffff");

            migrationBuilder.AddColumn<string>(
                name: "TextColor",
                schema: "identity",
                table: "TenantProfiles",
                type: "text",
                nullable: false,
                defaultValue: "#111827");

            migrationBuilder.AddColumn<string>(
                name: "ThemePreset",
                schema: "identity",
                table: "TenantProfiles",
                type: "text",
                nullable: false,
                defaultValue: "default");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "BorderRadius",
                schema: "identity",
                table: "TenantProfiles");

            migrationBuilder.DropColumn(
                name: "LoginLayout",
                schema: "identity",
                table: "TenantProfiles");

            migrationBuilder.DropColumn(
                name: "SurfaceColor",
                schema: "identity",
                table: "TenantProfiles");

            migrationBuilder.DropColumn(
                name: "TextColor",
                schema: "identity",
                table: "TenantProfiles");

            migrationBuilder.DropColumn(
                name: "ThemePreset",
                schema: "identity",
                table: "TenantProfiles");
        }
    }
}
