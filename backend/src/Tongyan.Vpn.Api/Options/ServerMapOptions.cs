namespace Tongyan.Vpn.Api.Options;

internal sealed record ServerMapOptions(string? Label, string? Latitude, string? Longitude, string? PublicIp)
{
    internal static ServerMapOptions Read(IConfiguration configuration)
    {
        var section = configuration.GetSection("Vpn:Map:Server");
        return new(ReadValue("Label"), ReadValue("Latitude"), ReadValue("Longitude"), ReadValue("PublicIp"));

        string? ReadValue(string key) => section[key]?.Trim() is { Length: > 0 } value ? value : null;
    }
}
