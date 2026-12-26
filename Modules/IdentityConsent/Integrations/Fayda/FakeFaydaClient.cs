using FaydHealth.Api.Configuration;
using Microsoft.Extensions.Options;

namespace FaydHealth.Api.Modules.IdentityConsent.Integrations.Fayda;

public sealed class FakeFaydaClient(IOptions<ConsentOptions> options) : IFaydaClient
{
    private const string DevVerificationCode = "123456";
    private const string SeededPatientFaydaId = "3078213602903794";
    private const string SeededPatientName = "Almaz Bekele";
    private readonly string _callbackUrl = options.Value.DevFaydaCallbackUrl;

    public Uri BuildLoginUrl(string state, string nonce)
    {
        var separator = _callbackUrl.Contains('?') ? '&' : '?';
        return new Uri(
            $"{_callbackUrl}{separator}state={Uri.EscapeDataString(state)}&nonce={Uri.EscapeDataString(nonce)}");
    }

    public Task<FaydaIdentity> CompleteLoginAsync(string code, string nonce)
    {
        if (!string.Equals(code, DevVerificationCode, StringComparison.Ordinal) &&
            !string.Equals(code, $"dev:{nonce}", StringComparison.Ordinal))
        {
            throw new FaydaAuthenticationException("The fake Fayda authorization code is invalid.");
        }

        return Task.FromResult(new FaydaIdentity(SeededPatientFaydaId, SeededPatientName, null));
    }
}
