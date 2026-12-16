using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;

namespace abcsxl.identity.www.Api;

/// <summary>
/// 统一认证 API 适配中间件：把 /api/auth/*/login 的 JSON 请求转换为 OpenIddict 令牌端点自定义 grant 表单请求。
/// 好处是统一认证 API 与标准 OIDC 共用同一套令牌生成、轮换、刷新与吊销实现。
/// </summary>
public sealed class AuthApiAdapterMiddleware
{
    private readonly RequestDelegate _next;

    /// <summary>构造函数。</summary>
    public AuthApiAdapterMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    /// <summary>中间件入口：匹配登录 JSON API 后改写请求并转发到 /connect/token。</summary>
    public async Task InvokeAsync(HttpContext context)
    {
        if (context.Request.Method != HttpMethods.Post)
        {
            await _next(context);
            return;
        }

        var path = context.Request.Path.Value ?? string.Empty;
        string? grantType = null;
        string? scenario = null;
        if (path.Equals("/api/auth/password/login", StringComparison.OrdinalIgnoreCase))
        {
            grantType = "password";
        }
        else if (path.Equals("/api/auth/sms/login", StringComparison.OrdinalIgnoreCase))
        {
            grantType = "sms";
        }
        else if (path.StartsWith("/api/auth/social/", StringComparison.OrdinalIgnoreCase) &&
                 path.EndsWith("/login", StringComparison.OrdinalIgnoreCase))
        {
            var middle = path["/api/auth/social/".Length..^"/login".Length];
            if (!string.IsNullOrWhiteSpace(middle) && !middle.Contains('/'))
            {
                grantType = "social";
                scenario = Uri.UnescapeDataString(middle);
            }
        }

        if (grantType is null)
        {
            await _next(context);
            return;
        }

        Dictionary<string, JsonElement>? body;
        try
        {
            body = await JsonSerializer.DeserializeAsync<Dictionary<string, JsonElement>>(
                context.Request.Body,
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true },
                context.RequestAborted);
        }
        catch (JsonException)
        {
            await WriteErrorAsync(context, StatusCodes.Status400BadRequest, "INVALID_REQUEST", "请求体不是有效的 JSON。");
            return;
        }

        if (body is null)
        {
            await WriteErrorAsync(context, StatusCodes.Status400BadRequest, "INVALID_REQUEST", "请求体不能为空。");
            return;
        }

        var form = new Dictionary<string, string>(StringComparer.Ordinal);
        var clientId = ReadString(body, "clientId");
        if (string.IsNullOrWhiteSpace(clientId))
        {
            await WriteErrorAsync(context, StatusCodes.Status400BadRequest, "INVALID_CLIENT", "缺少 clientId。");
            return;
        }
        form["client_id"] = clientId;
        var clientSecret = ReadString(body, "clientSecret");
        if (!string.IsNullOrWhiteSpace(clientSecret))
            form["client_secret"] = clientSecret;
        form["scope"] = ReadString(body, "scope") ?? "openid profile email phone offline_access";
        form["grant_type"] = grantType;
        var deviceId = ReadString(body, "deviceId") ?? ReadString(body, "device_id");
        if (!string.IsNullOrWhiteSpace(deviceId))
            form["device_id"] = deviceId;

        if (grantType == "password")
        {
            form["username"] = ReadString(body, "phone") ?? ReadString(body, "username") ?? string.Empty;
            form["password"] = ReadString(body, "password") ?? string.Empty;
        }
        else if (grantType == "sms")
        {
            form["phone"] = ReadString(body, "phone") ?? string.Empty;
            form["code"] = ReadString(body, "code") ?? string.Empty;
        }
        else if (grantType == "social")
        {
            form["scenario"] = scenario!;
            form["code"] = ReadString(body, "code") ?? string.Empty;
        }

        var encoded = string.Join("&", form.Select(kv => $"{Uri.EscapeDataString(kv.Key)}={Uri.EscapeDataString(kv.Value)}"));
        var bytes = Encoding.UTF8.GetBytes(encoded);
        context.Request.Path = "/connect/token";
        context.Request.QueryString = QueryString.Empty;
        context.Request.ContentType = "application/x-www-form-urlencoded";
        context.Request.ContentLength = bytes.Length;
        context.Request.Body = new MemoryStream(bytes);

        await _next(context);
    }

    /// <summary>读取 JSON 对象中的字符串字段，兼容首字母大小写。</summary>
    private static string? ReadString(Dictionary<string, JsonElement> body, string key)
    {
        foreach (var pair in body)
        {
            if (!string.Equals(pair.Key, key, StringComparison.OrdinalIgnoreCase))
                continue;
            return pair.Value.ValueKind switch
            {
                JsonValueKind.String => pair.Value.GetString(),
                JsonValueKind.Number => pair.Value.GetRawText(),
                _ => null
            };
        }
        return null;
    }

    /// <summary>输出统一错误 JSON。</summary>
    private static async Task WriteErrorAsync(HttpContext context, int statusCode, string code, string message)
    {
        context.Response.StatusCode = statusCode;
        context.Response.ContentType = "application/json; charset=utf-8";
        await context.Response.WriteAsync(JsonSerializer.Serialize(new { error = code, error_description = message }));
    }
}
