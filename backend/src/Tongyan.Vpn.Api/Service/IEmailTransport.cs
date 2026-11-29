using Tongyan.Vpn.Api.Common;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Api.Service;

internal sealed record EmailTransportResult(string Status, string? ErrorCode = null);

internal interface IEmailTransport
{
    Task<EmailTransportResult> SendAsync(EmailDeliveryJob job, EmailContent content, string authorizationCode,
        Func<bool> beginSubmission, CancellationToken token);
}
