using System.Reflection;
using System.Security.Cryptography.X509Certificates;

namespace HyperionDnieAgent.Services;

public static class ReniecChainHelper
{
    public static X509Certificate2[] BuildFullChain(X509Certificate2 signingCert)
    {
        var chainMap = new Dictionary<string, X509Certificate2>(StringComparer.OrdinalIgnoreCase)
        {
            [signingCert.Thumbprint] = signingCert
        };

        // 1. Leer los 5 certificados incrustados dentro del .exe
        var assembly = Assembly.GetExecutingAssembly();
        var certResources = assembly.GetManifestResourceNames()
            .Where(name => name.Contains(".certs.", StringComparison.OrdinalIgnoreCase));

        foreach (var resourceName in certResources)
        {
            try
            {
                using var stream = assembly.GetManifestResourceStream(resourceName);
                if (stream == null) continue;

                using var ms = new MemoryStream();
                stream.CopyTo(ms);
                var cert = new X509Certificate2(ms.ToArray());
                chainMap.TryAdd(cert.Thumbprint, cert);
            }
            catch
            {
                // Ignora recursos que no sean certificados válidos
            }
        }

        // 2. Respaldo opcional: carpeta certs/ externa junto al ejecutable
        var certsDir = Path.Combine(AppContext.BaseDirectory, "certs");
        if (Directory.Exists(certsDir))
        {
            foreach (var file in Directory.GetFiles(certsDir))
            {
                var ext = Path.GetExtension(file);
                if (!ext.Equals(".cer", StringComparison.OrdinalIgnoreCase) &&
                    !ext.Equals(".crt", StringComparison.OrdinalIgnoreCase) &&
                    !ext.Equals(".pem", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                try
                {
                    var cert = new X509Certificate2(file);
                    chainMap.TryAdd(cert.Thumbprint, cert);
                }
                catch
                {
                    // Ignora archivos que no sean certificados válidos
                }
            }
        }

        return chainMap.Values.ToArray();
    }
}