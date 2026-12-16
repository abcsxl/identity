namespace abcsxl.identity.Application.Auth.Providers;

/// <summary>
/// Provider 场景元数据注册表：提供内置及扩展场景的元数据查询。
/// </summary>
public interface IProviderScenarioRegistry
{
    /// <summary>获取全部场景元数据（按 Provider 与展示顺序）。</summary>
    IReadOnlyList<ProviderScenarioMetadata> GetAll();

    /// <summary>按场景标识获取元数据。</summary>
    ProviderScenarioMetadata? Find(string scenarioKey);
}
