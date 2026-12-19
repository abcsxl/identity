using abcsxl.identity.Application.Auth.TenantSettings;
using abcsxl.identity.Domain.Entities;
using abcsxl.identity.Infrastructure.Accounts;
using Microsoft.AspNetCore.Identity;
using Xunit;

namespace Identity.Tests;

/// <summary>租户感知密码校验器。</summary>
public class TenantPasswordValidatorTests
{
    private sealed class FakeSettingsService : ITenantSettingsService
    {
        private readonly IReadOnlyDictionary<string, string> _values;
        public FakeSettingsService(Dictionary<string, string> values) => _values = values;

        public Task<IReadOnlyDictionary<string, string>> GetNamespaceAsync(Guid tenantId, string @namespace, CancellationToken cancellationToken = default)
            => Task.FromResult(_values);

        public Task<IReadOnlyDictionary<string, string>> GetTenantOverridesAsync(Guid tenantId, string @namespace, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<IReadOnlyDictionary<string, string>> SaveNamespaceAsync(Guid tenantId, string @namespace, IReadOnlyDictionary<string, string?> values, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<IReadOnlyDictionary<string, string>> DeleteNamespaceAsync(Guid tenantId, string @namespace, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public string NormalizeValue(TenantSettingDefinition definition, string? value) => value ?? string.Empty;
    }

    private static TenantPasswordValidator Create(Dictionary<string, string>? settings = null)
        => new(new FakeSettingsService(settings ?? new Dictionary<string, string>()), new IdentityErrorDescriber());

    private static ApplicationUser User(Guid? tenantId = null)
        => ApplicationUser.Create(tenantId ?? Guid.NewGuid(), "user1");

    /// <summary>复杂度关闭时只校验最小长度。</summary>
    [Fact]
    public async Task Validate_DefaultPolicy_OnlyChecksLength()
    {
        var result = await Create().ValidateAsync(null!, User(), "abcdefgh");
        Assert.True(result.Succeeded);

        var tooShort = await Create().ValidateAsync(null!, User(), "abcdefg");
        Assert.False(tooShort.Succeeded);
        Assert.Contains(tooShort.Errors, x => x.Code == nameof(IdentityErrorDescriber.PasswordTooShort));
    }

    /// <summary>开启复杂度后要求大小写、数字与符号。</summary>
    [Fact]
    public async Task Validate_ComplexityEnabled_RequiresCharacterClasses()
    {
        var validator = Create(new Dictionary<string, string> { ["requireComplexity"] = "true" });

        var noUpper = await validator.ValidateAsync(null!, User(), "abcdefg1!");
        Assert.False(noUpper.Succeeded);
        Assert.Contains(noUpper.Errors, x => x.Code == nameof(IdentityErrorDescriber.PasswordRequiresUpper));

        var ok = await validator.ValidateAsync(null!, User(), "Abcdefg1!");
        Assert.True(ok.Succeeded);
    }

    /// <summary>最小长度来自租户设置。</summary>
    [Fact]
    public async Task Validate_UsesTenantMinLength()
    {
        var validator = Create(new Dictionary<string, string> { ["minLength"] = "12" });
        var result = await validator.ValidateAsync(null!, User(), "abcdefghijk");
        Assert.False(result.Succeeded);
        Assert.Contains(result.Errors, x => x.Code == nameof(IdentityErrorDescriber.PasswordTooShort));
    }

    /// <summary>空密码直接拒绝。</summary>
    [Fact]
    public async Task Validate_EmptyPassword_Fails()
    {
        var result = await Create().ValidateAsync(null!, User(), null);
        Assert.False(result.Succeeded);
    }
}
