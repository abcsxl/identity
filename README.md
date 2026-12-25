# identity

Open IdentityServer — 通用多租户 OpenID Connect / OAuth 2.0 与国内多端应用统一认证服务。

- 开源协议：MIT
- 代码根命名空间：`abcsxl.identity`
- 解决方案：`identity.slnx`
- 当前状态：B0-B6 核心已实现（本机联调通过；自动化测试与真实第三方平台凭据联调待补）
- 设计文档：[doc/通用认证服务设计-v1.1.15.md](doc/通用认证服务设计-v1.1.15.md)
- 部署与接入指南：[doc/部署与接入指南-v1.0.14.md](doc/部署与接入指南-v1.0.14.md)
- 演进路线：[doc/认证服务演进路线-v1.0.0.md](doc/认证服务演进路线-v1.0.0.md)

## 核心能力

- 标准 OIDC/OAuth2：授权码 + PKCE、刷新令牌轮换、UserInfo、Revoke、EndSession、Discovery、JWKS
- 多端登录：手机号 + 短信验证码、手机号 + 密码、微信/抖音/支付宝小程序登录（Provider → Scenario 配置与个人/企业主体能力矩阵）
- 统一账号：手机号（E.164）与第三方身份绑定/解绑、绑定/换绑手机号双验证码、撞号 `PHONE_OCCUPIED_CAN_MERGE` 引导、空号吸收合并
- 安全：短信验证码 HMAC 摘要存储与频控、密码失败锁定、Secret 与租户私钥 AES-256-GCM 信封加密、安全戳刷新令牌失效
- 多租户：租户 / 客户端 / Scope / 用户模型，创建租户同步创建初始管理员，租户管理员与平台管理员角色，租户设置与平台默认回退，审计日志
- 租户级 issuer 与密钥：`/tenants/{tenantCode}` 独立 issuer / JWKS，每租户 RSA 签名与加密密钥，Active/Passive/Disabled 轮换
- 管理与扩展：Razor/MVC 管理控制台（租户/设置/Provider/密钥/审计）、Minimal API、启动 Bootstrap 配置、扩展点（Provider/Config/AccountEvent/Claim/SmsSender）
- 部署：单 ASP.NET Core 宿主（`www`）单 Docker 镜像，首版 PostgreSQL（沿用 `db_identity`，独立 `identity` schema），预留多数据库兼容

## 项目结构

| 目录 | 说明 |
| --- | --- |
| `src/Domain` | 领域实体与枚举 |
| `src/Application` | 应用契约、用例接口、扩展点抽象 |
| `src/Infrastructure` | EF Core / PostgreSQL、Identity、OpenIddict 配置、Provider、短信、加密、密钥、设置与审计实现 |
| `src/www` | 唯一 Web 宿主：`Api/` 为 Minimal API（OIDC 与 JSON API），`Controllers + Views` 为 MVC 页面 |

## 快速验证

```bash
dotnet restore identity.slnx
dotnet build identity.slnx
dotnet run --project src/www/www.csproj
```

本地开发使用 `appsettings.Development.json` 的示例配置；生产部署必须通过 Secret/环境变量配置数据库连接、`Security:MasterKey` 与 `OpenIddict` 签名证书，参考 `deploy/appsettings.Production.example.json`、`deploy/kubernetes.example.yaml` 与部署指南。

> 仓库不包含任何具体部署方的租户、客户端、真实 AppID/AppSecret、短信通道凭据或业务数据；这些通过部署配置、Bootstrap、管理控制台或扩展点注入。
