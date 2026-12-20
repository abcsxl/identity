namespace abcsxl.identity.www.Models;

/// <summary>前端登出通知页模型：在隐藏 iframe 中通知各客户端后跳转。</summary>
public class LogoutFrontchannelViewModel
{
    /// <summary>前端登出地址列表。</summary>
    public IReadOnlyList<string> Urls { get; set; } = Array.Empty<string>();

    /// <summary>通知完成后的跳转地址。</summary>
    public string RedirectUrl { get; set; } = "/Account/Login";
}
