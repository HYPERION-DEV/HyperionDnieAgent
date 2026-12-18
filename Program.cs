using System.Text.Json;
using System.Windows.Forms;
using Fleck;
using HyperionDnieAgent.Models;
using HyperionDnieAgent.Services;
using HyperionDnieAgent.UI;

namespace HyperionDnieAgent;

internal static class Program
{
    private static readonly Pkcs11DnieService HardwareService = new();
    private static readonly PadesPdfSignerService PdfSignerService = new();
    private static readonly SemaphoreSlim HardwareLock = new(1, 1);

    [STAThread]
    static void Main()
    {
        ApplicationConfiguration.Initialize();

        var server = new WebSocketServer("ws://127.0.0.1:9000");
        server.Start(socket =>
        {
            socket.OnMessage = async message =>
            {
                SignRequest? req = null;
                try
                {
                    req = JsonSerializer.Deserialize<SignRequest>(message);
                    if (req == null) return;

                    var response = await HandleRequestAsync(req);
                    await socket.Send(JsonSerializer.Serialize(response));
                }
                catch (DnieHardwareException hwEx)
                {
                    await socket.Send(JsonSerializer.Serialize(new SignResponse
                    {
                        RequestId = req?.RequestId ?? "",
                        Success = false,
                        Action = req?.Action ?? "ERROR",
                        ErrorCode = hwEx.ErrorCode,
                        ErrorMessage = hwEx.Message
                    }));
                }
                catch (Exception ex)
                {
                    await socket.Send(JsonSerializer.Serialize(new SignResponse
                    {
                        RequestId = req?.RequestId ?? "",
                        Success = false,
                        Action = req?.Action ?? "ERROR",
                        ErrorCode = "SIGNING_FAILED",
                        ErrorMessage = $"Error inesperado en el agente local: {ex.Message}"
                    }));
                }
            };
        });

        // Ejecutar bucle de mensajes WinForms para permitir diálogos nativos de PIN sin bloquear el servidor
        Application.Run();
    }

    private static async Task<SignResponse> HandleRequestAsync(SignRequest req)
    {
        await HardwareLock.WaitAsync();
        try
        {
            if (req.Action == "PING" || req.Action == "GET_STATUS")
            {
                var (readerConnected, cardInserted, readerName, certInfo) = HardwareService.InspectHardware();
                return new SignResponse
                {
                    RequestId = req.RequestId,
                    Success = true,
                    Action = req.Action,
                    ReaderConnected = readerConnected,
                    CardInserted = cardInserted,
                    ReaderName = readerName,
                    Certificate = certInfo
                };
            }

            if (req.Action == "SIGN_BATCH")
            {
                if (req.Documents == null || req.Documents.Count == 0)
                    throw new DnieHardwareException("PDF_INVALID", "No se recibieron documentos PDF para firmar.");

                var (readerConnected, cardInserted, readerName, certInfo) = HardwareService.InspectHardware();
                if (!readerConnected)
                    throw new DnieHardwareException("READER_NOT_FOUND", "Conecte el lector Hyperion Intellireader al puerto USB.");
                if (!cardInserted || certInfo == null)
                    throw new DnieHardwareException("CARD_NOT_INSERTED", "Inserte el DNIe en el lector Hyperion.");

                // Solicitar PIN una sola vez en hilo UI nativo para firmar toda la boleta o lote completo
                string? enteredPin = null;
                var tcs = new TaskCompletionSource<string?>();

                var uiThread = new Thread(() =>
                {
                    using var prompt = new PinPromptForm(certInfo.SubjectName, certInfo.Dni, req.Documents.Count);
                    var result = prompt.ShowDialog();
                    tcs.SetResult(result == DialogResult.OK ? prompt.EnteredPin : null);
                });
                uiThread.SetApartmentState(ApartmentState.STA);
                uiThread.Start();

                enteredPin = await tcs.Task;
                if (string.IsNullOrWhiteSpace(enteredPin))
                    throw new DnieHardwareException("PIN_CANCELLED", "Operación cancelada por el usuario al solicitar el PIN.");

                var results = HardwareService.ExecuteWithPrivateKey(
                    enteredPin,
                    (signingCert, chainCerts, signCallback, verifiedInfo) =>
                    {
                        var signedList = new List<SignedDocumentResult>();
                        foreach (var doc in req.Documents)
                        {
                            var signedB64 = PdfSignerService.SignSinglePdfBase64(
                                doc.PdfBase64,
                                signingCert,
                                chainCerts,
                                signCallback,
                                verifiedInfo,
                                req.VisualConfig
                            );

                            signedList.Add(new SignedDocumentResult
                            {
                                DocumentId = doc.DocumentId,
                                FileName = doc.FileName,
                                SignedPdfBase64 = signedB64,
                                SignedAtIso = DateTimeOffset.UtcNow.ToString("o"),
                                SignerDni = verifiedInfo.Dni,
                                SignerName = verifiedInfo.SubjectName
                            });
                        }
                        return signedList;
                    }
                );

                return new SignResponse
                {
                    RequestId = req.RequestId,
                    Success = true,
                    Action = "SIGN_BATCH",
                    ReaderConnected = true,
                    CardInserted = true,
                    ReaderName = readerName,
                    Certificate = certInfo,
                    Results = results
                };
            }

            throw new DnieHardwareException("SIGNING_FAILED", $"Acción no soportada: {req.Action}");
        }
        finally
        {
            HardwareLock.Release();
        }
    }
}