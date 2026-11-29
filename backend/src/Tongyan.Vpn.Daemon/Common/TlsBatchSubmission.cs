namespace Tongyan.Vpn.Daemon.Common;

// 封批后只由发送者持有。终点在移交前固定，后续生成的密文不得被提前计为成功。
internal sealed class TlsBatchSubmission(byte[] buffer, int length, int clearLength, long endOffset,
    CancellationToken cancellation)
{
    internal byte[] Buffer { get; } = buffer;
    internal int Length { get; } = length;
    internal int ClearLength { get; } = clearLength;
    internal long EndOffset { get; } = endOffset;
    internal CancellationToken Cancellation { get; } = cancellation;
    internal TaskCompletionSource Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
}
