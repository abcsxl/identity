using com.abcsxl.identity.Application.Provisioning;

namespace com.abcsxl.identity.Application.Abstractions;

/// <summary>
/// 引导配置执行服务：按部署方声明的配置幂等创建租户、用户与客户端。
/// </summary>
public interface IProvisioningService
{
    /// <summary>执行引导配置，不覆盖已存在的租户、用户与客户端。</summary>
    Task ProvisionAsync(BootstrapOptions options, CancellationToken cancellationToken = default);
}
