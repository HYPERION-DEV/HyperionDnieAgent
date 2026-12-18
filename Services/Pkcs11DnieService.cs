using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using HyperionDnieAgent.Models;

namespace HyperionDnieAgent.Services;

public class DnieHardwareException : Exception
{
    public string ErrorCode { get; }
    public DnieHardwareException(string errorCode, string message) : base(message)
    {
        ErrorCode = errorCode;
    }
}

public sealed class Pkcs11DnieService
{
    private X509Certificate2? FindDnie3WindowsStoreCert()
    {
        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly);

        foreach (var cert in store.Certificates)
        {
            if (!cert.HasPrivateKey) continue;

            bool isReniec = cert.Issuer.Contains("RENIEC", StringComparison.OrdinalIgnoreCase) ||
                            cert.Subject.Contains("PNOPE-", StringComparison.OrdinalIgnoreCase) ||
                            cert.Subject.Contains("SERIALNUMBER=", StringComparison.OrdinalIgnoreCase);

            if (!isReniec) continue;

            var keyUsage = cert.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
            bool isNonRepudiation = keyUsage != null &&
                                    keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.NonRepudiation);

            bool isFirName = cert.Subject.Contains(" FIR ", StringComparison.OrdinalIgnoreCase);

            if (isNonRepudiation || isFirName)
            {
                return new X509Certificate2(cert);
            }
        }
        return null;
    }

    private static DnieCertificateInfo BuildCertInfo(X509Certificate2 cert, string readerName)
    {
        var subject = cert.Subject;

        var cnMatch = Regex.Match(subject, @"CN=([^,]+)");
        var rawCn = cnMatch.Success
            ? cnMatch.Groups[1].Value.Trim()
            : cert.GetNameInfo(X509NameType.SimpleName, false);
        var cleanName = Regex.Replace(rawCn, @"\s+(?:FIR|AUT)\s+\d{8}\s+hard$", "", RegexOptions.IgnoreCase).Trim();

        var dniMatch = Regex.Match(subject, @"(?:SERIALNUMBER|OID\.2\.5\.4\.5)=(?:PNOPE-)?([0-9]{8})", RegexOptions.IgnoreCase);
        var dni = dniMatch.Success ? dniMatch.Groups[1].Value : "00000000";

        return new DnieCertificateInfo
        {
            SubjectName = cleanName,
            Dni = dni,
            SerialNumber = cert.SerialNumber,
            Issuer = cert.GetNameInfo(X509NameType.SimpleName, true),
            ValidUntil = cert.NotAfter.ToString("yyyy-MM-dd"),
            ReaderName = readerName
        };
    }

    public (bool readerConnected, bool cardInserted, string? readerName, DnieCertificateInfo? certInfo) InspectHardware()
    {
        var winCert = FindDnie3WindowsStoreCert();
        if (winCert != null)
        {
            const string readerLabel = "Hyperion Intellireader (DNIe 3.0)";
            try
            {
                return (true, true, readerLabel, BuildCertInfo(winCert, readerLabel));
            }
            finally
            {
                winCert.Dispose();
            }
        }

        return (true, false, "Hyperion Intellireader", null);
    }

    public T ExecuteWithPrivateKey<T>(
        string pin,
        Func<X509Certificate2, X509Certificate2[], Func<byte[], byte[]>, DnieCertificateInfo, T> signCallback)
    {
        var winCert = FindDnie3WindowsStoreCert();
        if (winCert == null)
        {
            throw new DnieHardwareException(
                "CARD_NOT_INSERTED",
                "No se detectó el certificado de Firma Digital del DNIe 3.0. Verifique que la tarjeta esté bien insertada en el lector Hyperion."
            );
        }

        using var rsa = winCert.GetRSAPrivateKey();
        if (rsa == null)
        {
            winCert.Dispose();
            throw new DnieHardwareException("CERTIFICATE_NOT_FOUND", "No se pudo acceder a la clave privada del chip DNIe 3.0.");
        }

        try
        {
            if (rsa is RSACng rsaCng && !string.IsNullOrEmpty(pin))
            {
                var pinBytes = Encoding.Unicode.GetBytes(pin + "\0");
                rsaCng.Key.SetProperty(new CngProperty("SmartCardPin", pinBytes, CngPropertyOptions.None));
            }

            byte[] SignRawBytes(byte[] dataToSign)
            {
                try
                {
                    return rsa.SignData(dataToSign, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                }
                catch (CryptographicException cex)
                {
                    string msg = cex.Message.ToLowerInvariant();
                    if (msg.Contains("cancel"))
                        throw new DnieHardwareException("PIN_CANCELLED", "La operación de firma fue cancelada por el usuario.");
                    if (msg.Contains("pin") || msg.Contains("incorrect") || msg.Contains("wrong") || msg.Contains("chv"))
                        throw new DnieHardwareException("PIN_INCORRECT", "El PIN del DNIe 3.0 es incorrecto. Verifique e intente nuevamente.");
                    if (msg.Contains("block") || msg.Contains("lock"))
                        throw new DnieHardwareException("PIN_LOCKED", "El PIN de su DNIe 3.0 está bloqueado.");

                    throw new DnieHardwareException("SIGNING_FAILED", $"Error criptográfico del DNIe 3.0: {cex.Message}");
                }
            }

            var chainList = new List<X509Certificate2>();
            using (var x509Chain = new X509Chain())
            {
                x509Chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                x509Chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllFlags;
                x509Chain.Build(winCert);

                foreach (var element in x509Chain.ChainElements)
                {
                    chainList.Add(new X509Certificate2(element.Certificate));
                }
            }

            if (chainList.Count == 0)
            {
                chainList.Add(new X509Certificate2(winCert));
            }

            try
            {
                var certInfo = BuildCertInfo(winCert, "Hyperion Intellireader (DNIe 3.0)");
                return signCallback(winCert, chainList.ToArray(), SignRawBytes, certInfo);
            }
            finally
            {
                foreach (var c in chainList)
                {
                    c.Dispose();
                }
            }
        }
        finally
        {
            winCert.Dispose();
        }
    }
}