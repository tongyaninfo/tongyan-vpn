namespace Tongyan.Vpn.Storage.Common;

/// <summary>可对外暴露的业务结果；不携带 SQL、凭据或底层错误详情。</summary>
public sealed class StoreFault(int status, string code, string message) : Exception(message)
{
    public int Status { get; } = status;
    public string Code { get; } = code;
    public static StoreFault Invalid(string message) => new(400, "VALIDATION_FAILED", message);
    public static StoreFault Missing() => new(404, "RESOURCE_MISSING", "记录不存在。");
    public static StoreFault Conflict(string message) => new(409, "STATE_CONFLICT", message);
}
