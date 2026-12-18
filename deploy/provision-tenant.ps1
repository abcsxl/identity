param(
    [string]$BaseUrl = "http://localhost:7201",
    [Parameter(Mandatory = $true)][string]$PlatformUserName,
    [Parameter(Mandatory = $true)][string]$PlatformPassword,
    [Parameter(Mandatory = $true)][string]$ConfigPath,
    [string]$OutputSecretsPath = ""
)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Net.Http

function Get-Field([string]$html, [string]$name) {
    $m = [regex]::Match($html, 'name="' + [regex]::Escape($name) + '"([^>]*)')
    if (-not $m.Success) { return "" }
    $v = [regex]::Match($m.Groups[1].Value, 'value="([^"]*)"')
    if ($v.Success) { return [System.Net.WebUtility]::HtmlDecode($v.Groups[1].Value) }
    return ""
}

function New-RandomSecret([int]$bytes = 32) {
    $buffer = New-Object byte[] $bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($buffer) } finally { $rng.Dispose() }
    return [Convert]::ToBase64String($buffer).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

$handler = [System.Net.Http.HttpClientHandler]::new()
$handler.AllowAutoRedirect = $false
$handler.CookieContainer = [System.Net.CookieContainer]::new()
$client = [System.Net.Http.HttpClient]::new($handler)

function Send-Api([string]$method, [string]$url, [string]$json = "", [string]$csrf = "") {
    $request = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::new($method), $url)
    if ($csrf -ne "") { $request.Headers.TryAddWithoutValidation("X-CSRF-TOKEN", $csrf) | Out-Null }
    if ($json -ne "") { $request.Content = [System.Net.Http.StringContent]::new($json, [System.Text.Encoding]::UTF8, "application/json") }
    $response = $client.SendAsync($request).Result
    return [pscustomobject]@{ Status = [int]$response.StatusCode; Body = $response.Content.ReadAsStringAsync().Result }
}

# 平台管理员登录系统租户管理台（仅用 Cookie + Antiforgery，不直接操作数据库）
$base = $BaseUrl.TrimEnd('/')
$loginPage = $client.GetAsync($base + "/Account/Login").Result
$loginHtml = $loginPage.Content.ReadAsStringAsync().Result
$form = [System.Collections.Generic.Dictionary[string, string]]::new()
$form["__RequestVerificationToken"] = Get-Field $loginHtml "__RequestVerificationToken"
$form["TenantId"] = Get-Field $loginHtml "TenantId"
$form["ReturnUrl"] = ""
$form["UserName"] = $PlatformUserName
$form["Password"] = $PlatformPassword
$form["RememberMe"] = "false"
$loginResp = $client.PostAsync($base + "/Account/Login", [System.Net.Http.FormUrlEncodedContent]::new($form)).Result
if ([int]$loginResp.StatusCode -ne 302) {
    throw "Platform admin login failed: HTTP $([int]$loginResp.StatusCode)"
}
$loginLocation = $loginResp.Headers.Location.ToString()
if ($loginLocation -match "ChangePassword") {
    throw "Platform admin must change password before provisioning."
}

$config = Get-Content -Raw -Encoding UTF8 $ConfigPath | ConvertFrom-Json
$tenantConfig = $config.tenant
if (-not $tenantConfig -or [string]::IsNullOrWhiteSpace($tenantConfig.code)) {
    throw "Config missing tenant.code"
}
$tenantCode = ([string]$tenantConfig.code).Trim().ToLowerInvariant()

$adminPage = $client.GetStringAsync($base + "/Admin/Tenants").Result
$csrf = Get-Field $adminPage "__RequestVerificationToken"
if ([string]::IsNullOrWhiteSpace($csrf)) { throw "Failed to read antiforgery token from admin page." }

$tenantsJson = $client.GetStringAsync($base + "/api/admin/tenants").Result
$tenantsParsed = $tenantsJson | ConvertFrom-Json
$tenants = @($tenantsParsed | ForEach-Object { $_ })
$tenant = $tenants | Where-Object { $_.tenantCode -eq $tenantCode } | Select-Object -First 1
if (-not $tenant) {
    $createBody = @{
        code = $tenantCode
        displayName = $tenantConfig.displayName
        description = $tenantConfig.description
        adminUserName = $tenantConfig.adminUserName
        adminPassword = $tenantConfig.adminPassword
        adminDisplayName = $tenantConfig.adminDisplayName
        adminEmail = $tenantConfig.adminEmail
        adminPhoneNumber = $tenantConfig.adminPhoneNumber
        mustChangePassword = if ($null -ne $tenantConfig.mustChangePassword) { [bool]$tenantConfig.mustChangePassword } else { $true }
    } | ConvertTo-Json -Depth 4
    $r = Send-Api "POST" ($base + "/api/admin/tenants") $createBody $csrf
    if ($r.Status -ne 201) { throw "Create tenant failed: HTTP $($r.Status) $($r.Body)" }
    $tenant = $r.Body | ConvertFrom-Json
    Write-Output ("CREATED_TENANT " + $tenant.tenantCode + " " + $tenant.id)
} else {
    Write-Output ("EXISTS_TENANT " + $tenant.tenantCode + " " + $tenant.id)
}
$tenantId = $tenant.id

# 可选租户品牌资料：仅在配置提供 profile 时调用管理 API，字段省略表示不修改现有值。
if ($null -ne $tenantConfig.profile) {
    $profile = $tenantConfig.profile
    $profileBody = @{
        primaryColor = if ($profile.primaryColor) { [string]$profile.primaryColor } else { "#2563eb" }
        backgroundColor = if ($profile.backgroundColor) { [string]$profile.backgroundColor } else { "#f4f6fb" }
    }
    foreach ($field in @("brandName", "loginTitle", "loginSubtitle", "footerText", "supportEmail", "supportPhone", "websiteUrl", "termsUrl", "privacyUrl")) {
        $prop = $profile.PSObject.Properties[$field]
        if ($null -ne $prop) { $profileBody[$field] = $prop.Value }
    }
    $logoProp = $profile.PSObject.Properties["logoBase64"]
    if ($null -ne $logoProp) {
        if ([string]::IsNullOrWhiteSpace([string]$logoProp.Value)) { $profileBody["removeLogo"] = $true }
        else { $profileBody["logoData"] = [string]$logoProp.Value }
    }
    $faviconProp = $profile.PSObject.Properties["faviconBase64"]
    if ($null -ne $faviconProp) {
        if ([string]::IsNullOrWhiteSpace([string]$faviconProp.Value)) { $profileBody["removeFavicon"] = $true }
        else { $profileBody["faviconData"] = [string]$faviconProp.Value }
    }
    $profileJson = $profileBody | ConvertTo-Json -Depth 4
    $r = Send-Api "PUT" ($base + "/api/tenant/profile?tenantId=" + $tenantId) $profileJson $csrf
    if ($r.Status -lt 200 -or $r.Status -ge 300) { throw "Save tenant profile failed: HTTP $($r.Status) $($r.Body)" }
    Write-Output ("UPDATED_PROFILE " + $tenantCode + " HTTP " + $r.Status)
}

$existingScopesJson = $client.GetStringAsync($base + "/api/tenant/scopes?tenantId=" + $tenantId).Result
$existingScopesData = $existingScopesJson | ConvertFrom-Json
$existingScopes = @($existingScopesData.scopes | ForEach-Object { $_.Name })
foreach ($scope in @($config.scopes)) {
    if (-not $scope -or [string]::IsNullOrWhiteSpace($scope.name)) { continue }
    $scopeName = ([string]$scope.name).Trim().ToLowerInvariant()
    $scopeBody = @{
        name = $scopeName
        displayName = $scope.displayName
        description = $scope.description
        audiences = @($scope.audiences)
        isEnabled = if ($null -ne $scope.isEnabled) { [bool]$scope.isEnabled } else { $true }
    } | ConvertTo-Json -Depth 4
    if ($existingScopes -contains $scopeName) {
        $r = Send-Api "PUT" ($base + "/api/tenant/scopes/" + [uri]::EscapeDataString($scopeName) + "?tenantId=" + $tenantId) $scopeBody $csrf
        Write-Output ("UPDATED_SCOPE " + $scopeName + " HTTP " + $r.Status)
    } else {
        $r = Send-Api "POST" ($base + "/api/tenant/scopes?tenantId=" + $tenantId) $scopeBody $csrf
        Write-Output ("CREATED_SCOPE " + $scopeName + " HTTP " + $r.Status)
    }
    if ($r.Status -lt 200 -or $r.Status -ge 300) { throw "Save scope $scopeName failed: HTTP $($r.Status) $($r.Body)" }
}

$existingClientsJson = $client.GetStringAsync($base + "/api/tenant/clients?tenantId=" + $tenantId).Result
$existingClientsData = $existingClientsJson | ConvertFrom-Json
$existingClients = @($existingClientsData.clients | ForEach-Object { $_.ClientId })
$secrets = @{}
foreach ($cl in @($config.clients)) {
    if (-not $cl -or [string]::IsNullOrWhiteSpace($cl.clientId)) { continue }
    $clientId = ([string]$cl.clientId).Trim()
    $clientType = if ($cl.clientType) { ([string]$cl.clientType).Trim().ToLowerInvariant() } else { "confidential" }
    $isPublic = $clientType -eq "public"
    $secret = [string]$cl.clientSecret
    $secretGenerated = $false
    if (-not $isPublic -and [string]::IsNullOrWhiteSpace($secret)) {
        if ($existingClients -contains $clientId) {
            $secret = $null
        } else {
            $secret = New-RandomSecret 32
            $secretGenerated = $true
        }
    }
    $clientBody = @{
        clientId = $clientId
        displayName = if ($cl.displayName) { $cl.displayName } else { $clientId }
        clientType = $clientType
        channel = if ($cl.channel) { ([string]$cl.channel).Trim().ToLowerInvariant() } else { "public" }
        allowBackendAccounts = if ($null -ne $cl.allowBackendAccounts) { [bool]$cl.allowBackendAccounts } else { $false }
        clientSecret = $secret
        allowedGrantTypes = @($cl.allowedGrantTypes)
        scopes = @($cl.scopes)
        redirectUris = @($cl.redirectUris)
        postLogoutRedirectUris = @($cl.postLogoutRedirectUris)
    } | ConvertTo-Json -Depth 5
    if ($existingClients -contains $clientId) {
        $r = Send-Api "PUT" ($base + "/api/tenant/clients/" + [uri]::EscapeDataString($clientId) + "?tenantId=" + $tenantId) $clientBody $csrf
        Write-Output ("UPDATED_CLIENT " + $clientId + " HTTP " + $r.Status)
    } else {
        $r = Send-Api "POST" ($base + "/api/tenant/clients?tenantId=" + $tenantId) $clientBody $csrf
        Write-Output ("CREATED_CLIENT " + $clientId + " HTTP " + $r.Status)
        if ($r.Status -ge 200 -and $r.Status -lt 300 -and -not $isPublic -and $secret) {
            $secrets[$clientId] = [pscustomobject]@{ clientId = $clientId; clientSecret = $secret; generated = $secretGenerated }
        }
    }
    if ($r.Status -lt 200 -or $r.Status -ge 300) { throw "Save client $clientId failed: HTTP $($r.Status) $($r.Body)" }
}

if ($secrets.Count -gt 0) {
    $secretJson = $secrets.Values | ConvertTo-Json -Depth 3
    if (-not [string]::IsNullOrWhiteSpace($OutputSecretsPath)) {
        Set-Content -Path $OutputSecretsPath -Value $secretJson -Encoding UTF8
        Write-Output ("SECRETS_WRITTEN " + $OutputSecretsPath)
    }
    Write-Output "NEW_CLIENT_SECRETS:"
    Write-Output $secretJson
} else {
    Write-Output "NO_NEW_CLIENT_SECRETS"
}

Write-Output ("PROVISION_OK tenant=" + $tenantCode + " id=" + $tenantId)
