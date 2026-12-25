using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace abcsxl.identity.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class AddRoleAuthorization : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "RoleNameIndex",
                schema: "identity",
                table: "Roles");

            migrationBuilder.AddColumn<bool>(
                name: "IsMaster",
                schema: "identity",
                table: "Tenants",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<DateTime>(
                name: "CreatedAt",
                schema: "identity",
                table: "Roles",
                type: "timestamp with time zone",
                nullable: false,
                defaultValue: new DateTime(1, 1, 1, 0, 0, 0, 0, DateTimeKind.Unspecified));

            migrationBuilder.AddColumn<string>(
                name: "Description",
                schema: "identity",
                table: "Roles",
                type: "character varying(500)",
                maxLength: 500,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "DisplayName",
                schema: "identity",
                table: "Roles",
                type: "character varying(200)",
                maxLength: 200,
                nullable: false,
                defaultValue: "");

            migrationBuilder.AddColumn<bool>(
                name: "IsSystem",
                schema: "identity",
                table: "Roles",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<int>(
                name: "Kind",
                schema: "identity",
                table: "Roles",
                type: "integer",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.CreateTable(
                name: "RolePermissions",
                schema: "identity",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    RoleId = table.Column<Guid>(type: "uuid", nullable: false),
                    Permission = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_RolePermissions", x => x.Id);
                    table.ForeignKey(
                        name: "FK_RolePermissions_Roles_RoleId",
                        column: x => x.RoleId,
                        principalSchema: "identity",
                        principalTable: "Roles",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_Roles_TenantId_NormalizedName",
                schema: "identity",
                table: "Roles",
                columns: new[] { "TenantId", "NormalizedName" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "RoleNameIndex",
                schema: "identity",
                table: "Roles",
                column: "NormalizedName");

            migrationBuilder.CreateIndex(
                name: "IX_RolePermissions_Role_Permission",
                schema: "identity",
                table: "RolePermissions",
                columns: new[] { "RoleId", "Permission" },
                unique: true);

            // 数据迁移：回填主租户标记，拆分历史全局角色并按用户所在租户重绑关联，避免租户之间串角色或提权。
            migrationBuilder.Sql("""
                DO $$
                DECLARE
                    master_id uuid;
                    r RECORD;
                    t RECORD;
                    target_id uuid;
                    new_id uuid;
                    raw_name text;
                    prefixed_name text;
                    normalized_name text;
                    owner_is_master boolean;
                    target_kind integer;
                    user_tenant uuid;
                BEGIN
                    UPDATE identity."Tenants" SET "IsMaster" = true WHERE lower("Code") = 'system';
                    SELECT "Id" INTO master_id FROM identity."Tenants" WHERE "IsMaster" = true ORDER BY "CreatedAt" LIMIT 1;

                    FOR r IN SELECT * FROM identity."Roles" WHERE "TenantId" IS NULL LOOP
                        raw_name := lower(trim(coalesce(r."Name", '')));
                        IF raw_name = '' THEN
                            raw_name := 'role';
                        END IF;

                        IF raw_name = 'platform_admin' AND master_id IS NOT NULL THEN
                            UPDATE identity."Roles"
                            SET "TenantId" = master_id, "Name" = 'platform_admin', "NormalizedName" = 'PLATFORM_ADMIN',
                                "Kind" = 1, "IsSystem" = true,
                                "DisplayName" = '平台管理员', "Description" = '平台控制台全权，固定不可修改',
                                "CreatedAt" = now()
                            WHERE "Id" = r."Id";
                            DELETE FROM identity."UserRoles" ur
                            USING identity."Users" u
                            WHERE ur."RoleId" = r."Id" AND u."Id" = ur."UserId" AND u."TenantId" <> master_id;
                        ELSIF raw_name = 'tenant_admin' THEN
                            FOR t IN SELECT "Id" FROM identity."Tenants" WHERE NOT "IsMaster" LOOP
                                SELECT "Id" INTO target_id FROM identity."Roles" WHERE "TenantId" = t."Id" AND "NormalizedName" = 'TENANT_ADMIN' LIMIT 1;
                                IF target_id IS NULL THEN
                                    new_id := gen_random_uuid();
                                    INSERT INTO identity."Roles"("Id","Name","NormalizedName","ConcurrencyStamp","TenantId","CreatedAt","Description","DisplayName","IsSystem","Kind")
                                    VALUES (new_id, 'tenant_admin', 'TENANT_ADMIN', gen_random_uuid()::text, t."Id", now(), '本租户管理台全权，固定不可修改', '租户管理员', true, 2);
                                    target_id := new_id;
                                END IF;
                                INSERT INTO identity."UserRoles"("UserId","RoleId")
                                SELECT ur."UserId", target_id
                                FROM identity."UserRoles" ur
                                JOIN identity."Users" u ON u."Id" = ur."UserId"
                                WHERE ur."RoleId" = r."Id" AND u."TenantId" = t."Id"
                                ON CONFLICT DO NOTHING;
                            END LOOP;
                            DELETE FROM identity."UserRoles" WHERE "RoleId" = r."Id";
                            DELETE FROM identity."RoleClaims" WHERE "RoleId" = r."Id";
                            DELETE FROM identity."Roles" WHERE "Id" = r."Id";
                        ELSE
                            FOR user_tenant IN
                                SELECT DISTINCT u."TenantId"
                                FROM identity."UserRoles" ur
                                JOIN identity."Users" u ON u."Id" = ur."UserId"
                                WHERE ur."RoleId" = r."Id"
                            LOOP
                                SELECT "IsMaster" INTO owner_is_master FROM identity."Tenants" WHERE "Id" = user_tenant;
                                IF owner_is_master THEN
                                    prefixed_name := CASE WHEN raw_name LIKE 'platform\_%' ESCAPE '\' THEN raw_name ELSE 'platform_' || raw_name END;
                                    target_kind := 1;
                                ELSE
                                    IF raw_name LIKE 'platform\_%' ESCAPE '\' THEN
                                        prefixed_name := 'tenant_' || raw_name;
                                    ELSIF raw_name LIKE 'tenant\_%' ESCAPE '\' THEN
                                        prefixed_name := raw_name;
                                    ELSE
                                        prefixed_name := 'tenant_' || raw_name;
                                    END IF;
                                    target_kind := 3;
                                END IF;
                                normalized_name := upper(prefixed_name);
                                SELECT "Id" INTO target_id FROM identity."Roles"
                                WHERE "TenantId" = user_tenant AND "NormalizedName" = normalized_name LIMIT 1;
                                IF target_id IS NULL THEN
                                    new_id := gen_random_uuid();
                                    INSERT INTO identity."Roles"("Id","Name","NormalizedName","ConcurrencyStamp","TenantId","CreatedAt","Description","DisplayName","IsSystem","Kind")
                                    VALUES (new_id, prefixed_name, normalized_name, gen_random_uuid()::text, user_tenant, now(), NULL, left(coalesce(r."Name", prefixed_name), 200), false, target_kind);
                                    target_id := new_id;
                                END IF;
                                INSERT INTO identity."UserRoles"("UserId","RoleId")
                                SELECT ur."UserId", target_id
                                FROM identity."UserRoles" ur
                                JOIN identity."Users" u ON u."Id" = ur."UserId"
                                WHERE ur."RoleId" = r."Id" AND u."TenantId" = user_tenant
                                ON CONFLICT DO NOTHING;
                            END LOOP;
                            DELETE FROM identity."UserRoles" WHERE "RoleId" = r."Id";
                            DELETE FROM identity."RoleClaims" WHERE "RoleId" = r."Id";
                            DELETE FROM identity."Roles" WHERE "Id" = r."Id";
                        END IF;
                    END LOOP;

                    -- 兜底：去除仍为空 TenantId 的孤儿角色（无任何租户归属）。
                    DELETE FROM identity."UserRoles" ur USING identity."Roles" orphan_role WHERE ur."RoleId" = orphan_role."Id" AND orphan_role."TenantId" IS NULL;
                    DELETE FROM identity."RoleClaims" rc USING identity."Roles" orphan_role WHERE rc."RoleId" = orphan_role."Id" AND orphan_role."TenantId" IS NULL;
                    DELETE FROM identity."Roles" WHERE "TenantId" IS NULL;
                END $$;
                """);

            migrationBuilder.AlterColumn<Guid>(
                name: "TenantId",
                schema: "identity",
                table: "Roles",
                type: "uuid",
                nullable: false,
                defaultValue: new Guid("00000000-0000-0000-0000-000000000000"),
                oldClrType: typeof(Guid),
                oldType: "uuid",
                oldNullable: true);

            migrationBuilder.AddForeignKey(
                name: "FK_Roles_Tenants_TenantId",
                schema: "identity",
                table: "Roles",
                column: "TenantId",
                principalSchema: "identity",
                principalTable: "Tenants",
                principalColumn: "Id",
                onDelete: ReferentialAction.Cascade);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropForeignKey(
                name: "FK_Roles_Tenants_TenantId",
                schema: "identity",
                table: "Roles");

            migrationBuilder.DropTable(
                name: "RolePermissions",
                schema: "identity");

            migrationBuilder.DropIndex(
                name: "IX_Roles_TenantId_NormalizedName",
                schema: "identity",
                table: "Roles");

            migrationBuilder.DropIndex(
                name: "RoleNameIndex",
                schema: "identity",
                table: "Roles");

            migrationBuilder.DropColumn(
                name: "IsMaster",
                schema: "identity",
                table: "Tenants");

            migrationBuilder.DropColumn(
                name: "CreatedAt",
                schema: "identity",
                table: "Roles");

            migrationBuilder.DropColumn(
                name: "Description",
                schema: "identity",
                table: "Roles");

            migrationBuilder.DropColumn(
                name: "DisplayName",
                schema: "identity",
                table: "Roles");

            migrationBuilder.DropColumn(
                name: "IsSystem",
                schema: "identity",
                table: "Roles");

            migrationBuilder.DropColumn(
                name: "Kind",
                schema: "identity",
                table: "Roles");

            migrationBuilder.AlterColumn<Guid>(
                name: "TenantId",
                schema: "identity",
                table: "Roles",
                type: "uuid",
                nullable: true,
                oldClrType: typeof(Guid),
                oldType: "uuid");

            migrationBuilder.CreateIndex(
                name: "RoleNameIndex",
                schema: "identity",
                table: "Roles",
                column: "NormalizedName",
                unique: true);
        }
    }
}
