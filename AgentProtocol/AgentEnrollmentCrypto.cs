using System.Security.Cryptography;
using System.Text;

namespace ServerPilot.AgentProtocol;

/// <summary>
/// Mutual authentication and payload encryption helpers for Windows Agent enrollment.
/// Both the ServerPilot hub and the enrolling Agent prove possession of the shared
/// per-ticket hubAuthKey via HMAC-SHA256 + AES-256-GCM bound to clientNonce and TLS fingerprint.
/// </summary>
public static class AgentEnrollmentCrypto
{
    private const string EncKeyDomain = "sp-enroll-enc-v1|";
    private const string ReqAadDomain = "sp-enroll-req-v1|";
    private const string ClientProofDomain = "sp-enroll-client-v1|";
    private const string ServerProofDomain = "sp-enroll-server-v1|";

    public static string GenerateNonce() =>
        ToBase64Url(RandomNumberGenerator.GetBytes(24));

    public static string EncryptAgentToken(string hubAuthKey, string clientNonce, string hostFingerprint, string agentToken)
    {
        var key = DeriveEncryptionKey(hubAuthKey);
        var aad = Encoding.UTF8.GetBytes($"{ReqAadDomain}{clientNonce}|{hostFingerprint}");
        var plain = Encoding.UTF8.GetBytes(agentToken);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var cipher = new byte[plain.Length];
        try
        {
            using var aes = new AesGcm(key, 16);
            aes.Encrypt(nonce, plain, cipher, tag, aad);
            return $"{ToBase64Url(nonce)}.{ToBase64Url(tag)}.{ToBase64Url(cipher)}";
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    public static bool TryDecryptAgentToken(string hubAuthKey, string clientNonce, string hostFingerprint, string encryptedToken, out string agentToken)
    {
        agentToken = "";
        if (string.IsNullOrWhiteSpace(hubAuthKey) || string.IsNullOrWhiteSpace(encryptedToken))
            return false;
        var parts = encryptedToken.Split('.');
        if (parts.Length != 3) return false;

        var key = DeriveEncryptionKey(hubAuthKey);
        try
        {
            var nonce = FromBase64Url(parts[0]);
            var tag = FromBase64Url(parts[1]);
            var cipher = FromBase64Url(parts[2]);
            if (nonce.Length != 12 || tag.Length != 16 || cipher.Length == 0 || cipher.Length > 4096)
                return false;

            var aad = Encoding.UTF8.GetBytes($"{ReqAadDomain}{clientNonce}|{hostFingerprint}");
            var plain = new byte[cipher.Length];
            try
            {
                using var aes = new AesGcm(key, 16);
                aes.Decrypt(nonce, cipher, tag, plain, aad);
                agentToken = Encoding.UTF8.GetString(plain);
                return !string.IsNullOrWhiteSpace(agentToken);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plain);
            }
        }
        catch
        {
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public static string ComputeClientProof(string hubAuthKey, string clientNonce, string hostFingerprint, string encryptedToken)
    {
        var key = Encoding.UTF8.GetBytes(hubAuthKey);
        var data = Encoding.UTF8.GetBytes($"{ClientProofDomain}{clientNonce}|{hostFingerprint}|{encryptedToken}");
        try
        {
            return ToBase64Url(HMACSHA256.HashData(key, data));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public static bool VerifyClientProof(string hubAuthKey, string clientNonce, string hostFingerprint, string encryptedToken, string? presentedProof)
    {
        if (string.IsNullOrWhiteSpace(presentedProof)) return false;
        var expected = ComputeClientProof(hubAuthKey, clientNonce, hostFingerprint, encryptedToken);
        return FixedTimeEquals(expected, presentedProof.Trim());
    }

    public static string ComputeServerProof(string hubAuthKey, string clientNonce, string hostFingerprint, string agentToken, string serverId)
    {
        var tokenHashHex = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(agentToken))).ToLowerInvariant();
        var key = Encoding.UTF8.GetBytes(hubAuthKey);
        var data = Encoding.UTF8.GetBytes($"{ServerProofDomain}{clientNonce}|{hostFingerprint}|{tokenHashHex}|{serverId}");
        try
        {
            return ToBase64Url(HMACSHA256.HashData(key, data));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public static bool VerifyServerProof(string hubAuthKey, string clientNonce, string hostFingerprint, string agentToken, string serverId, string? presentedProof)
    {
        if (string.IsNullOrWhiteSpace(presentedProof)) return false;
        var expected = ComputeServerProof(hubAuthKey, clientNonce, hostFingerprint, agentToken, serverId);
        return FixedTimeEquals(expected, presentedProof.Trim());
    }

    public static bool FixedTimeEquals(string? a, string? b)
    {
        if (string.IsNullOrEmpty(a) || string.IsNullOrEmpty(b)) return false;
        var ba = Encoding.UTF8.GetBytes(a);
        var bb = Encoding.UTF8.GetBytes(b);
        return ba.Length == bb.Length && CryptographicOperations.FixedTimeEquals(ba, bb);
    }

    private static byte[] DeriveEncryptionKey(string hubAuthKey) =>
        SHA256.HashData(Encoding.UTF8.GetBytes(EncKeyDomain + hubAuthKey));

    private static string ToBase64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).Replace('+', '-').Replace('/', '_').TrimEnd('=');

    private static byte[] FromBase64Url(string s)
    {
        var padded = s.Replace('-', '+').Replace('_', '/');
        switch (padded.Length % 4)
        {
            case 2: padded += "=="; break;
            case 3: padded += "="; break;
        }
        return Convert.FromBase64String(padded);
    }
}
