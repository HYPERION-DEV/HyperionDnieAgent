using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using HyperionDnieAgent.Models;
using iText.Forms.Form.Element;
using iText.IO.Font.Constants;
using iText.IO.Image;
using iText.Kernel.Font;
using iText.Kernel.Pdf;
using iText.Layout.Borders;
using iText.Layout.Element;
using iText.Layout.Properties;
using iText.Signatures;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.Ess;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Utilities.Collections;
using Org.BouncyCastle.X509;
using Attribute = Org.BouncyCastle.Asn1.Cms.Attribute;
using CmsAttributeTable = Org.BouncyCastle.Asn1.Cms.AttributeTable;
using PdfRect = iText.Kernel.Geom.Rectangle;

namespace HyperionDnieAgent.Services;

public sealed class PadesPdfSignerService
{
    private const int MaxStampBase64Length = 300_000; // ~200 KB decodificados

    /// <summary>
    /// Generador de SignedAttributes que preserva exactamente nuestros atributos PAdES-BASELINE-B
    /// y evita que DefaultSignedAttributeTableGenerator agregue Pkcs9AtSigningTime automáticamente.
    /// </summary>
    private sealed class FixedSignedAttributeTableGenerator : CmsAttributeTableGenerator
    {
        private readonly CmsAttributeTable _table;
        public FixedSignedAttributeTableGenerator(CmsAttributeTable table) => _table = table;

        public CmsAttributeTable GetAttributes(IDictionary<CmsAttributeTableParameter, object> parameters) => _table;
    }

    private sealed class DnieContentSigner : ISignatureFactory
    {
        private readonly Func<byte[], byte[]> _hardwareSignCallback;
        private readonly AlgorithmIdentifier _algId;

        public DnieContentSigner(Func<byte[], byte[]> hardwareSignCallback)
        {
            _hardwareSignCallback = hardwareSignCallback;
            _algId = new AlgorithmIdentifier(PkcsObjectIdentifiers.Sha256WithRsaEncryption, DerNull.Instance);
        }

        public object AlgorithmDetails => _algId;

        public IStreamCalculator<IBlockResult> CreateCalculator()
        {
            return new DnieStreamCalculator(_hardwareSignCallback);
        }
    }

    private sealed class DnieStreamCalculator : IStreamCalculator<IBlockResult>
    {
        private readonly MemoryStream _buffer = new();
        private readonly Func<byte[], byte[]> _hardwareSignCallback;

        public DnieStreamCalculator(Func<byte[], byte[]> hardwareSignCallback)
        {
            _hardwareSignCallback = hardwareSignCallback;
        }

        public Stream Stream => _buffer;

        public IBlockResult GetResult()
        {
            byte[] signatureBytes = _hardwareSignCallback(_buffer.ToArray());
            return new SimpleBlockResult(signatureBytes);
        }
    }

    private sealed class PadesBExternalContainer : IExternalSignatureContainer
    {
        private readonly Org.BouncyCastle.X509.X509Certificate _signingCert;
        private readonly List<Org.BouncyCastle.X509.X509Certificate> _chain;
        private readonly Func<byte[], byte[]> _hardwareSignCallback;

        public PadesBExternalContainer(
            Org.BouncyCastle.X509.X509Certificate signingCert,
            List<Org.BouncyCastle.X509.X509Certificate> chain,
            Func<byte[], byte[]> hardwareSignCallback)
        {
            _signingCert = signingCert;
            _chain = chain;
            _hardwareSignCallback = hardwareSignCallback;
        }

        public void ModifySigningDictionary(PdfDictionary signDic)
        {
            signDic.Put(PdfName.Filter, PdfName.Adobe_PPKLite);
            signDic.Put(PdfName.SubFilter, new PdfName("ETSI.CAdES.detached"));
        }

        public byte[] Sign(Stream data)
        {
            byte[] contentBytes;
            using (var ms = new MemoryStream())
            {
                data.CopyTo(ms);
                contentBytes = ms.ToArray();
            }

            // 1. Calcular el digest SHA-256 del /ByteRange del PDF
            byte[] pdfDigest = SHA256.HashData(contentBytes);

            // 2. Atributo ESSCertIDv2 (OID 1.2.840.113549.1.9.16.2.47) conforme a PAdES-BASELINE-B (ETSI EN 319 142-1)
            byte[] certHash = SHA256.HashData(_signingCert.GetEncoded());
            var sha256AlgId = new AlgorithmIdentifier(NistObjectIdentifiers.IdSha256); // sin DerNull.Instance

            var issuerSerial = new IssuerSerial(
                new GeneralNames(new GeneralName(_signingCert.IssuerDN)),
                new DerInteger(_signingCert.SerialNumber)
            );

            var essCertIdV2 = new EssCertIDv2(sha256AlgId, certHash, issuerSerial);
            var signingCertV2 = new SigningCertificateV2(new[] { essCertIdV2 });

            // 3. Construir SignedAttributes sin Pkcs9AtSigningTime (la fecha va en /M del diccionario PDF)
            var signedAttrsMap = new Dictionary<DerObjectIdentifier, object>
            {
                {
                    PkcsObjectIdentifiers.Pkcs9AtContentType,
                    new Attribute(PkcsObjectIdentifiers.Pkcs9AtContentType, new DerSet(PkcsObjectIdentifiers.Data))
                },
                {
                    PkcsObjectIdentifiers.Pkcs9AtMessageDigest,
                    new Attribute(PkcsObjectIdentifiers.Pkcs9AtMessageDigest, new DerSet(new DerOctetString(pdfDigest)))
                },
                {
                    PkcsObjectIdentifiers.IdAASigningCertificateV2,
                    new Attribute(PkcsObjectIdentifiers.IdAASigningCertificateV2, new DerSet(signingCertV2))
                }
            };

            var signedAttrGen = new FixedSignedAttributeTableGenerator(new CmsAttributeTable(signedAttrsMap));
            var signerInfoGenBuilder = new SignerInfoGeneratorBuilder()
                .WithSignedAttributeGenerator(signedAttrGen);

            var contentSigner = new DnieContentSigner(_hardwareSignCallback);
            var signerInfoGen = signerInfoGenBuilder.Build(contentSigner, _signingCert);

            // 4. Generar CMS Detached con la cadena completa de RENIEC incrustada
            var cmsGen = new CmsSignedDataGenerator();
            cmsGen.AddSignerInfoGenerator(signerInfoGen);

            var certStore = CollectionUtilities.CreateStore(_chain);
            cmsGen.AddCertificates(certStore);

            // Contenido vacío porque nuestro MessageDigest ya corresponde al /ByteRange del PDF
            var msg = new CmsProcessableByteArray(Array.Empty<byte>());
            CmsSignedData signedData = cmsGen.Generate(msg, false);

            return signedData.GetEncoded();
        }
    }

    public string SignSinglePdfBase64(
        string rawPdfBase64,
        X509Certificate2 signingCert,
        X509Certificate2[] chainCerts,
        Func<byte[], byte[]> hardwareSignCallback,
        DnieCertificateInfo certInfo,
        SignVisualConfig? visualConfig)
    {
        var cleanB64 = rawPdfBase64.Contains("base64,")
            ? rawPdfBase64.Split("base64,")[1]
            : rawPdfBase64;

        byte[] pdfBytes;
        try
        {
            pdfBytes = Convert.FromBase64String(cleanB64.Trim());
        }
        catch
        {
            throw new DnieHardwareException("PDF_INVALID", "El archivo PDF recibido en Base64 está corrupto o mal formado.");
        }

        var cfg = visualConfig ?? new SignVisualConfig();
        var parser = new X509CertificateParser();
        var bcSigningCert = parser.ReadCertificate(signingCert.RawData);
        var bcChain = chainCerts
            .Select(c => parser.ReadCertificate(c.RawData))
            .ToList();

        string fieldName = $"SIG_DNIE_{certInfo.Dni}_{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}";

        using var inputStream = new MemoryStream(pdfBytes);
        using var outputStream = new MemoryStream();

        var reader = new PdfReader(inputStream);
        var signer = new PdfSigner(reader, outputStream, new StampingProperties().UseAppendMode());

        int targetPage = Math.Max(1, Math.Min(cfg.Page, signer.GetDocument().GetNumberOfPages()));

        // Tamaño de letra configurable (4 a 14 pt)
        float fontSize = cfg.FontSize > 0 ? Math.Clamp(cfg.FontSize, 4.0f, 14.0f) : 6.5f;

        // El sello mantiene su tamaño original fijo (no crece ni se encoge con la letra)
        float stampColWidth = cfg.Width * 0.40f;
        float stampMaxHeight = Math.Max(1f, cfg.Height - 4f);

        // Misma fórmula que PdfSignatureCanvas.tsx: escala solo cuando la letra pasa de 6.5 pt
        float textScale = Math.Max(1.0f, fontSize / 6.5f);
        float textColWidth = (cfg.Width - stampColWidth) * textScale;

        // Recuadro final expandido para evitar recortes
        float finalWidth = stampColWidth + textColWidth;
        float finalHeight = cfg.Height * textScale;

        // Mantiene anclada la esquina superior izquierda donde el usuario soltó la firma
        float topY = cfg.Y + cfg.Height;
        var rect = new PdfRect(cfg.X, topY - finalHeight, finalWidth, finalHeight);

        signer.SetFieldName(fieldName);
        signer.SetReason(cfg.Reason);
        signer.SetLocation(cfg.Location);
        signer.SetPageRect(rect);
        signer.SetPageNumber(targetPage);

        // Hora local de Perú en formato exacto de ReFirma: dd/MM/yyyy HH:mm:ss-0500
        var peruTime = DateTimeOffset.UtcNow.ToOffset(TimeSpan.FromHours(-5));
        string formattedDate = peruTime.ToString("dd/MM/yyyy HH:mm:ss'-0500'");

        // Formato exacto tipo ReFirma: incluye FIR DNI hard en el nombre
        var signerDisplay = $"{certInfo.SubjectName} FIR {certInfo.Dni} hard";

        var signatureText =
            $"Firmado digitalmente por:\n" +
            $"{signerDisplay}\n" +
            $"Motivo: {cfg.Reason}\n" +
            $"Fecha: {formattedDate}";

        var font = PdfFontFactory.CreateFont(StandardFonts.HELVETICA);
        var appearance = new SignatureFieldAppearance(fieldName);

        // Párrafo con interlineado cómodo y sin márgenes
        var textParagraph = new Paragraph(signatureText)
            .SetFont(font)
            .SetFontSize(fontSize)
            .SetMultipliedLeading(1.2f)
            .SetMargin(0);

        if (!string.IsNullOrWhiteSpace(cfg.StampImageBase64))
        {
            var cleanImgB64 = cfg.StampImageBase64.Contains("base64,")
                ? cfg.StampImageBase64.Split("base64,")[1]
                : cfg.StampImageBase64;

            cleanImgB64 = cleanImgB64.Trim();

            if (cleanImgB64.Length > MaxStampBase64Length)
            {
                throw new DnieHardwareException(
                    "IMAGE_TOO_LARGE",
                    "La imagen del sello es demasiado pesada. Usa un PNG optimizado."
                );
            }

            try
            {
                byte[] imgBytes = Convert.FromBase64String(cleanImgB64);
                ImageData imageData = ImageDataFactory.Create(imgBytes);

                var logoImg = new iText.Layout.Element.Image(imageData)
                    .SetMaxWidth(Math.Max(1f, stampColWidth - 4f))
                    .SetMaxHeight(stampMaxHeight)
                    .SetAutoScale(true);

                // Tabla de ancho fijo con las dimensiones finales ya escaladas
                var layoutTable = new Table(UnitValue.CreatePointArray(new float[] { stampColWidth, textColWidth }))
                    .SetFixedLayout()
                    .SetWidth(finalWidth)
                    .SetHeight(finalHeight)
                    .SetBorder(Border.NO_BORDER);

                layoutTable.AddCell(new Cell()
                    .Add(logoImg)
                    .SetBorder(Border.NO_BORDER)
                    .SetVerticalAlignment(VerticalAlignment.MIDDLE)
                    .SetHorizontalAlignment(iText.Layout.Properties.HorizontalAlignment.CENTER)
                    .SetPadding(1f));

                layoutTable.AddCell(new Cell()
                    .Add(textParagraph)
                    .SetBorder(Border.NO_BORDER)
                    .SetVerticalAlignment(VerticalAlignment.MIDDLE)
                    .SetPaddingLeft(3f)
                    .SetPaddingRight(1f)
                    .SetPaddingTop(0f)
                    .SetPaddingBottom(0f));

                appearance.SetContent(new Div().Add(layoutTable));
            }
            catch
            {
                appearance.SetContent(new Div().Add(textParagraph));
            }
        }
        else
        {
            appearance.SetContent(new Div().Add(textParagraph));
        }

        signer.SetSignatureAppearance(appearance);

        var externalContainer = new PadesBExternalContainer(bcSigningCert, bcChain, hardwareSignCallback);

        // Genera PAdES-BASELINE-B estricto (ETSI EN 319 142-1)
        signer.SignExternalContainer(externalContainer, 16384);

        return Convert.ToBase64String(outputStream.ToArray());
    }
}