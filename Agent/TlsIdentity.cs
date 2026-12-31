using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ServerPilot.AgentProtocol;

namespace ServerPilot.Agent;

public static class TlsIdentity
{
    public const string CertFileName = "agent-cert.pfx";

    public static X509Certificate2 LoadOrCreateCertificate(string baseDir, bool forceRotate = false)
    {
        var pfxPath = Path.Combine(baseDir, CertFileName);
        if (!forceRotate && File.Exists(pfxPath))
        {
            try
            {
                var loaded = new X509Certificate2(
                    pfxPath,
                    (string?)null,
                    X509KeyStorageFlags.Exportable);
                if (loaded.HasPrivateKey && loaded.NotAfter > DateTime.UtcNow.AddDays(7))
                    return loaded;
                loaded.Dispose();
            }
            catch
            {
                // Regenerate corrupted/unreadable certificate
            }
        }

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest(
            $"CN=ServerPilot-Agent-{Environment.MachineName}",
            ecdsa,
            HashAlgorithmName.SHA256);

        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false)); // Server Authentication

        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        san.AddIpAddress(IPAddress.Loopback);
        san.AddIpAddress(IPAddress.IPv6Loopback);
        try
        {
            if (!string.IsNullOrWhiteSpace(Environment.MachineName))
                san.AddDnsName(Environment.MachineName);
        }
        catch { }
        req.CertificateExtensions.Add(san.Build());

        var now = DateTimeOffset.UtcNow;
        using var created = req.CreateSelfSigned(now.AddMinutes(-5), now.AddYears(10));
        var pfxBytes = created.Export(X509ContentType.Pfx);
        Directory.CreateDirectory(baseDir);
        File.WriteAllBytes(pfxPath, pfxBytes);

        return new X509Certificate2(
            pfxBytes,
            (string?)null,
            X509KeyStorageFlags.Exportable);
    }

    public static string GenerateSecureToken()
    {
        var bytes = RandomNumberGenerator.GetBytes(32);
        return "spag_" + Convert.ToBase64String(bytes).Replace('+', '-').Replace('/', '_').TrimEnd('=');
    }

    public static string GetFingerprint(X509Certificate2 cert) =>
        AgentFraming.ComputeCertificateFingerprint(cert);
}
