using System.Buffers.Binary;

namespace Tongyan.Vpn.Protocol;

public enum CstpFrameType : byte
{
    Data = 0, DpdRequest = 3, DpdResponse = 4, Disconnect = 5,
    KeepAlive = 7, CompressedData = 8, Terminate = 9
}

public enum CstpHeaderError { None, InvalidHeader, UnknownType, PayloadTooLarge, InvalidKeepAlive }

public static class CstpCodec
{
    public const int HeaderSize = 8;

    // TLS 是字节流。调用方先读满固定帧头，校验后才按声明长度读取负载。
    public static bool TryReadHeader(ReadOnlySpan<byte> header, int maxPayload,
        out CstpFrameType type, out int length)
        => TryReadHeader(header, maxPayload, out type, out length, out _);

    public static bool TryReadHeader(ReadOnlySpan<byte> header, int maxPayload,
        out CstpFrameType type, out int length, out CstpHeaderError error)
    {
        type = default;
        length = 0;
        error = CstpHeaderError.InvalidHeader;
        if (header.Length < HeaderSize || !header[..4].SequenceEqual("STF\x01"u8) || header[7] != 0)
            return false;

        var candidate = (CstpFrameType)header[6];
        int size = BinaryPrimitives.ReadUInt16BigEndian(header[4..]);
        if (!Enum.IsDefined(candidate)) { error = CstpHeaderError.UnknownType; return false; }
        if (size > maxPayload) { error = CstpHeaderError.PayloadTooLarge; return false; }
        if (candidate == CstpFrameType.KeepAlive && size != 0) { error = CstpHeaderError.InvalidKeepAlive; return false; }

        error = CstpHeaderError.None;
        type = candidate;
        length = size;
        return true;
    }

    public static byte[] Encode(CstpFrameType type, ReadOnlySpan<byte> payload)
    {
        var bytes = new byte[GetFrameSize(type, payload)];
        WriteFrame(type, payload, bytes);
        return bytes;
    }

    // 允许调用方提供跨异步发送持有的缓冲区。仅写实际帧长，池内旧内容不能进入帧头。
    public static void Encode(CstpFrameType type, ReadOnlySpan<byte> payload, Span<byte> destination)
    {
        if (destination.Length < GetFrameSize(type, payload))
            throw new ArgumentException("Destination is too small for the CSTP frame.", nameof(destination));
        WriteFrame(type, payload, destination);
    }

    private static int GetFrameSize(CstpFrameType type, ReadOnlySpan<byte> payload)
    {
        if (!Enum.IsDefined(type) || payload.Length > ushort.MaxValue ||
            (type == CstpFrameType.KeepAlive && !payload.IsEmpty))
            throw new ArgumentOutOfRangeException(nameof(payload));
        return HeaderSize + payload.Length;
    }

    private static void WriteFrame(CstpFrameType type, ReadOnlySpan<byte> payload, Span<byte> bytes)
    {
        // payload 可以和目标重叠，先用支持重叠的 CopyTo 移入载荷区，再覆盖帧头。
        payload.CopyTo(bytes[HeaderSize..]);
        "STF\x01"u8.CopyTo(bytes);
        BinaryPrimitives.WriteUInt16BigEndian(bytes[4..], (ushort)payload.Length);
        bytes[6] = (byte)type;
        bytes[7] = 0;
    }
}
