using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace abcsxl.identity.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class RenameTenantRealmToCode : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.RenameColumn(
                name: "Realm",
                schema: "identity",
                table: "Tenants",
                newName: "Code");

            migrationBuilder.RenameIndex(
                name: "IX_Tenants_Realm",
                schema: "identity",
                table: "Tenants",
                newName: "IX_Tenants_Code");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.RenameColumn(
                name: "Code",
                schema: "identity",
                table: "Tenants",
                newName: "Realm");

            migrationBuilder.RenameIndex(
                name: "IX_Tenants_Code",
                schema: "identity",
                table: "Tenants",
                newName: "IX_Tenants_Realm");
        }
    }
}
