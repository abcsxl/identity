using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace abcsxl.identity.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class AddClientLogoutUris : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "BackchannelLogoutUri",
                schema: "identity",
                table: "TenantClientPolicies",
                type: "text",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "FrontchannelLogoutUri",
                schema: "identity",
                table: "TenantClientPolicies",
                type: "text",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "BackchannelLogoutUri",
                schema: "identity",
                table: "TenantClientPolicies");

            migrationBuilder.DropColumn(
                name: "FrontchannelLogoutUri",
                schema: "identity",
                table: "TenantClientPolicies");
        }
    }
}
