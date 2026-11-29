using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace ServerPilot;

/// <summary>
/// Minimal, zero-dependency, AOT-safe ZIP archive writer supporting both standard Deflate entries
/// and WinZip AE-2 AES-256 encrypted entries (method 99, extra field 0x9901, PBKDF2-HMAC-SHA1 +
/// AES-256-CTR little-endian 1-based counter + HMAC-SHA1-80). Compatible with 7-Zip, WinRAR,
/// Bandizip, macOS Archive Utility / Keka, and standard System.IO.Compression for unencrypted entries.
/// </summary>
internal sealed class WinZipAes256Writer : IDisposable
{
    private sealed record CentralEntry(
        byte[] NameBytes,
        ushort VersionNeeded,
        ushort Flags,
        ushort Method,
        ushort DosTime,
        ushort DosDate,
        uint Crc32,
        uint CompressedSize,
        uint UncompressedSize,
        byte[] ExtraField,
        uint LocalHeaderOffset);

    private readonly Stream _output;
    private readonly bool _leaveOpen;
    private readonly List<CentralEntry> _entries = [];
    private bool _finished;

    private static readonly uint[] CrcTable = BuildCrcTable();

    public WinZipAes256Writer(Stream output, bool leaveOpen = true)
    {
        _output = output;
        _leaveOpen = leaveOpen;
    }

    public void AddPlainEntry(string entryName, byte[] data)
    {
        EnsureOpen();
        var nameBytes = Encoding.UTF8.GetBytes(entryName.Replace('\\', '/'));
        var crc = ComputeCrc32(data);
        var compressed = DeflateRaw(data);
        ushort method = 8;
        byte[] payload = compressed;
        if (compressed.Length >= data.Length)
        {
            method = 0;
            payload = data;
        }
        WriteEntryCore(nameBytes, versionNeeded: 20, flags: 0x0800, method, crc, payload, (uint)data.Length, []);
    }

    public void AddAes256Entry(string entryName, byte[] plainData, string passphrase)
    {
        EnsureOpen();
        var nameBytes = Encoding.UTF8.GetBytes(entryName.Replace('\\', '/'));
        var deflated = DeflateRaw(plainData);
        ushort actualMethod = 8;
        byte[] rawToEncrypt = deflated;
        if (deflated.Length >= plainData.Length)
        {
            actualMethod = 0;
            rawToEncrypt = plainData;
        }

        var salt = RandomNumberGenerator.GetBytes(16); // AES-256 uses 16-byte salt per WinZip AE spec
        var passBytes = Encoding.UTF8.GetBytes(passphrase);
        var derived = Rfc2898DeriveBytes.Pbkdf2(passBytes, salt, 1000, HashAlgorithmName.SHA1, 66);
        try
        {
            var encKey = derived.AsSpan(0, 32).ToArray();
            var authKey = derived.AsSpan(32, 32).ToArray();
            var pwVerify = derived.AsSpan(64, 2).ToArray();
            try
            {
                var cipher = Aes256CtrLittleEndian(rawToEncrypt, encKey);
                var macFull = HMACSHA1.HashData(authKey, cipher);
                var payload = new byte[16 + 2 + cipher.Length + 10];
                Buffer.BlockCopy(salt, 0, payload, 0, 16);
                Buffer.BlockCopy(pwVerify, 0, payload, 16, 2);
                Buffer.BlockCopy(cipher, 0, payload, 18, cipher.Length);
                Buffer.BlockCopy(macFull, 0, payload, 18 + cipher.Length, 10);

                // WinZip AES extra field (0x9901, 7-byte payload): AE-2 (0x0002), 'A','E', AES-256 (0x03), actualMethod
                var extra = new byte[11];
                BinaryPrimitives.WriteUInt16LittleEndian(extra.AsSpan(0, 2), 0x9901);
                BinaryPrimitives.WriteUInt16LittleEndian(extra.AsSpan(2, 2), 7);
                BinaryPrimitives.WriteUInt16LittleEndian(extra.AsSpan(4, 2), 2); // AE-2
                extra[6] = (byte)'A';
                extra[7] = (byte)'E';
                extra[8] = 0x03; // AES-256
                BinaryPrimitives.WriteUInt16LittleEndian(extra.AsSpan(9, 2), actualMethod);

                // AE-2 sets CRC-32 to 0 (integrity protected by 10-byte HMAC-SHA1)
                WriteEntryCore(nameBytes, versionNeeded: 51, flags: 0x0801, method: 99, crc32: 0, payload, (uint)plainData.Length, extra);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(encKey);
                CryptographicOperations.ZeroMemory(authKey);
                CryptographicOperations.ZeroMemory(pwVerify);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passBytes);
            CryptographicOperations.ZeroMemory(derived);
            if (!ReferenceEquals(rawToEncrypt, plainData))
                CryptographicOperations.ZeroMemory(rawToEncrypt);
        }
    }

    private void WriteEntryCore(byte[] nameBytes, ushort versionNeeded, ushort flags, ushort method, uint crc32, byte[] payload, uint uncompressedSize, byte[] extraField)
    {
        var now = DateTime.UtcNow;
        var dosTime = (ushort)((now.Hour << 11) | (now.Minute << 5) | (now.Second >> 1));
        var dosDate = (ushort)(((Math.Max(1980, now.Year) - 1980) << 9) | (now.Month << 5) | now.Day);
        var localOffset = checked((uint)_output.Position);
        var compSize = checked((uint)payload.Length);

        Span<byte> lfh = stackalloc byte[30];
        BinaryPrimitives.WriteUInt32LittleEndian(lfh[0..4], 0x04034b50);
        BinaryPrimitives.WriteUInt16LittleEndian(lfh[4..6], versionNeeded);
        BinaryPrimitives.WriteUInt16LittleEndian(lfh[6..8], flags);
        BinaryPrimitives.WriteUInt16LittleEndian(lfh[8..10], method);
        BinaryPrimitives.WriteUInt16LittleEndian(lfh[10..12], dosTime);
        BinaryPrimitives.WriteUInt16LittleEndian(lfh[12..14], dosDate);
        BinaryPrimitives.WriteUInt32LittleEndian(lfh[14..18], crc32);
        BinaryPrimitives.WriteUInt32LittleEndian(lfh[18..22], compSize);
        BinaryPrimitives.WriteUInt32LittleEndian(lfh[22..26], uncompressedSize);
        BinaryPrimitives.WriteUInt16LittleEndian(lfh[26..28], checked((ushort)nameBytes.Length));
        BinaryPrimitives.WriteUInt16LittleEndian(lfh[28..30], checked((ushort)extraField.Length));

        _output.Write(lfh);
        _output.Write(nameBytes);
        if (extraField.Length > 0) _output.Write(extraField);
        _output.Write(payload);

        _entries.Add(new CentralEntry(nameBytes, versionNeeded, flags, method, dosTime, dosDate, crc32, compSize, uncompressedSize, extraField, localOffset));
    }

    public void Finish()
    {
        if (_finished) return;
        _finished = true;

        var cdStart = checked((uint)_output.Position);
        Span<byte> cdh = stackalloc byte[46];
        foreach (var e in _entries)
        {
            cdh.Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(cdh[0..4], 0x02014b50);
            BinaryPrimitives.WriteUInt16LittleEndian(cdh[4..6], 51); // version made by
            BinaryPrimitives.WriteUInt16LittleEndian(cdh[6..8], e.VersionNeeded);
            BinaryPrimitives.WriteUInt16LittleEndian(cdh[8..10], e.Flags);
            BinaryPrimitives.WriteUInt16LittleEndian(cdh[10..12], e.Method);
            BinaryPrimitives.WriteUInt16LittleEndian(cdh[12..14], e.DosTime);
            BinaryPrimitives.WriteUInt16LittleEndian(cdh[14..16], e.DosDate);
            BinaryPrimitives.WriteUInt32LittleEndian(cdh[16..20], e.Crc32);
            BinaryPrimitives.WriteUInt32LittleEndian(cdh[20..24], e.CompressedSize);
            BinaryPrimitives.WriteUInt32LittleEndian(cdh[24..28], e.UncompressedSize);
            BinaryPrimitives.WriteUInt16LittleEndian(cdh[28..30], checked((ushort)e.NameBytes.Length));
            BinaryPrimitives.WriteUInt16LittleEndian(cdh[30..32], checked((ushort)e.ExtraField.Length));
            BinaryPrimitives.WriteUInt32LittleEndian(cdh[42..46], e.LocalHeaderOffset);

            _output.Write(cdh);
            _output.Write(e.NameBytes);
            if (e.ExtraField.Length > 0) _output.Write(e.ExtraField);
        }

        var cdSize = checked((uint)_output.Position - cdStart);
        Span<byte> eocd = stackalloc byte[22];
        eocd.Clear();
        BinaryPrimitives.WriteUInt32LittleEndian(eocd[0..4], 0x06054b50);
        BinaryPrimitives.WriteUInt16LittleEndian(eocd[8..10], checked((ushort)_entries.Count));
        BinaryPrimitives.WriteUInt16LittleEndian(eocd[10..12], checked((ushort)_entries.Count));
        BinaryPrimitives.WriteUInt32LittleEndian(eocd[12..16], cdSize);
        BinaryPrimitives.WriteUInt32LittleEndian(eocd[16..20], cdStart);
        _output.Write(eocd);
        _output.Flush();
    }

    public void Dispose()
    {
        Finish();
        if (!_leaveOpen) _output.Dispose();
    }

    private void EnsureOpen()
    {
        if (_finished) throw new ObjectDisposedException(nameof(WinZipAes256Writer));
    }

    private static byte[] DeflateRaw(byte[] data)
    {
        using var ms = new MemoryStream();
        using (var ds = new DeflateStream(ms, CompressionLevel.Optimal, leaveOpen: true))
            ds.Write(data, 0, data.Length);
        return ms.ToArray();
    }

    private static byte[] Aes256CtrLittleEndian(byte[] input, byte[] key)
    {
        var output = new byte[input.Length];
        if (input.Length == 0) return output;

        using var aes = Aes.Create();
        aes.KeySize = 256;
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        aes.Key = key;

        using var enc = aes.CreateEncryptor();
        var counter = new byte[16];
        var keystream = new byte[16];
        var offset = 0;
        while (offset < input.Length)
        {
            // Increment 128-bit little-endian counter starting at 1
            for (var i = 0; i < 16; i++)
            {
                if (++counter[i] != 0) break;
            }
            enc.TransformBlock(counter, 0, 16, keystream, 0);
            var take = Math.Min(16, input.Length - offset);
            for (var j = 0; j < take; j++)
                output[offset + j] = (byte)(input[offset + j] ^ keystream[j]);
            offset += take;
        }
        CryptographicOperations.ZeroMemory(keystream);
        return output;
    }

    private static uint[] BuildCrcTable()
    {
        var table = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            var c = i;
            for (var j = 0; j < 8; j++)
                c = (c & 1) != 0 ? 0xedb88320u ^ (c >> 1) : c >> 1;
            table[i] = c;
        }
        return table;
    }

    private static uint ComputeCrc32(byte[] data)
    {
        var crc = 0xffffffffu;
        foreach (var b in data)
            crc = CrcTable[(crc ^ b) & 0xff] ^ (crc >> 8);
        return crc ^ 0xffffffffu;
    }
}
