using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace ServerPilot.AgentProtocol;

public static class AgentFraming
{
    public const int MaxMessageBytes = 16 * 1024 * 1024; // 16 MiB

    public static string ComputeCertificateFingerprint(X509Certificate cert)
    {
        var hash = SHA256.HashData(cert.GetRawCertData());
        return "SHA256:" + Convert.ToBase64String(hash).TrimEnd('=');
    }

    public static async Task SendAsync(
        Stream stream,
        AgentMessage message,
        SemaphoreSlim sendLock,
        CancellationToken cancellationToken)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(message, AgentProtocolJsonContext.Default.AgentMessage);
        if (payload.Length > MaxMessageBytes)
            throw new InvalidOperationException("Agent message exceeds maximum allowed frame size.");

        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);

        await sendLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await stream.WriteAsync(header, cancellationToken).ConfigureAwait(false);
            await stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            sendLock.Release();
        }
    }

    public static async Task<AgentMessage?> ReceiveAsync(
        Stream stream,
        CancellationToken cancellationToken)
    {
        var header = new byte[4];
        var read = await ReadExactOrEofAsync(stream, header, cancellationToken).ConfigureAwait(false);
        if (read == 0)
            return null;

        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length <= 0 || length > MaxMessageBytes)
            throw new InvalidDataException($"Invalid agent frame length: {length}");

        var payload = new byte[length];
        await stream.ReadExactlyAsync(payload, cancellationToken).ConfigureAwait(false);
        return JsonSerializer.Deserialize(payload, AgentProtocolJsonContext.Default.AgentMessage);
    }

    public static async Task CopyExactAsync(
        Stream source,
        Stream destination,
        long totalBytes,
        CancellationToken cancellationToken)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(262144);
        try
        {
            var remaining = totalBytes;
            while (remaining > 0)
            {
                var toRead = (int)Math.Min(buffer.Length, remaining);
                var read = await source.ReadAsync(buffer.AsMemory(0, toRead), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                    throw new EndOfStreamException($"Stream ended prematurely with {remaining} bytes remaining.");

                await destination.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                remaining -= read;
            }
            await destination.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static async Task<int> ReadExactOrEofAsync(
        Stream stream,
        byte[] buffer,
        CancellationToken cancellationToken)
    {
        var totalRead = 0;
        while (totalRead < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(totalRead), cancellationToken).ConfigureAwait(false);
            if (n == 0)
            {
                if (totalRead == 0) return 0;
                throw new EndOfStreamException("Unexpected EOF while reading frame header.");
            }
            totalRead += n;
        }
        return totalRead;
    }
}
