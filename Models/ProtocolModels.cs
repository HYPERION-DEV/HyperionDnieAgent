using System.Text.Json.Serialization;

namespace HyperionDnieAgent.Models;

public class SignRequest
{
    [JsonPropertyName("requestId")]
    public string RequestId { get; set; } = string.Empty;

    [JsonPropertyName("action")]
    public string Action { get; set; } = "PING";

    [JsonPropertyName("documents")]
    public List<SignDocumentItem>? Documents { get; set; }

    [JsonPropertyName("visualConfig")]
    public SignVisualConfig? VisualConfig { get; set; }
}

public class SignDocumentItem
{
    [JsonPropertyName("documentId")]
    public string DocumentId { get; set; } = string.Empty;

    [JsonPropertyName("fileName")]
    public string FileName { get; set; } = string.Empty;

    [JsonPropertyName("pdfBase64")]
    public string PdfBase64 { get; set; } = string.Empty;
}

public class SignVisualConfig
{
    [JsonPropertyName("page")]
    public int Page { get; set; } = 1;

    [JsonPropertyName("x")]
    public float X { get; set; } = 28f;

    [JsonPropertyName("y")]
    public float Y { get; set; } = 52f;

    [JsonPropertyName("width")]
    public float Width { get; set; } = 185f;

    [JsonPropertyName("height")]
    public float Height { get; set; } = 46f;

    [JsonPropertyName("reason")]
    public string Reason { get; set; } = "Conformidad y recepción de Boleta de Pago (D.S. N° 001-98-TR)";

    [JsonPropertyName("location")]
    public string Location { get; set; } = "Perú";

    // Nuevo: Imagen PNG/JPG del sello (96x96 px) en Base64 enviada en memoria por la web
    [JsonPropertyName("stampImageBase64")]
    public string? StampImageBase64 { get; set; }

    // Nuevo: Tamaño de fuente para el texto de razón y ubicación (en puntos)
    [JsonPropertyName("fontSize")]
    public float FontSize { get; set; } = 6.5f;
}

public class DnieCertificateInfo
{
    [JsonPropertyName("subjectName")]
    public string SubjectName { get; set; } = string.Empty;

    [JsonPropertyName("dni")]
    public string Dni { get; set; } = string.Empty;

    [JsonPropertyName("serialNumber")]
    public string SerialNumber { get; set; } = string.Empty;

    [JsonPropertyName("issuer")]
    public string Issuer { get; set; } = string.Empty;

    [JsonPropertyName("validUntil")]
    public string ValidUntil { get; set; } = string.Empty;

    [JsonPropertyName("readerName")]
    public string ReaderName { get; set; } = string.Empty;
}

public class SignedDocumentResult
{
    [JsonPropertyName("documentId")]
    public string DocumentId { get; set; } = string.Empty;

    [JsonPropertyName("fileName")]
    public string FileName { get; set; } = string.Empty;

    [JsonPropertyName("signedPdfBase64")]
    public string SignedPdfBase64 { get; set; } = string.Empty;

    [JsonPropertyName("signedAtIso")]
    public string SignedAtIso { get; set; } = string.Empty;

    [JsonPropertyName("signerDni")]
    public string SignerDni { get; set; } = string.Empty;

    [JsonPropertyName("signerName")]
    public string SignerName { get; set; } = string.Empty;
}

public class SignResponse
{
    [JsonPropertyName("requestId")]
    public string RequestId { get; set; } = string.Empty;

    [JsonPropertyName("success")]
    public bool Success { get; set; }

    [JsonPropertyName("action")]
    public string Action { get; set; } = string.Empty;

    [JsonPropertyName("errorCode")]
    public string? ErrorCode { get; set; }

    [JsonPropertyName("errorMessage")]
    public string? ErrorMessage { get; set; }

    [JsonPropertyName("readerConnected")]
    public bool ReaderConnected { get; set; }

    [JsonPropertyName("cardInserted")]
    public bool CardInserted { get; set; }

    [JsonPropertyName("readerName")]
    public string? ReaderName { get; set; }

    [JsonPropertyName("certificate")]
    public DnieCertificateInfo? Certificate { get; set; }

    [JsonPropertyName("results")]
    public List<SignedDocumentResult>? Results { get; set; }
}