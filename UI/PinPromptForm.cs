using System.Drawing;
using System.Windows.Forms;

namespace HyperionDnieAgent.UI;

public sealed class PinPromptForm : Form
{
    private readonly TextBox _pinBox;
    public string EnteredPin => _pinBox.Text;

    public PinPromptForm(string signerName, string dni, int docCount)
    {
        Text = "Hyperion DNIe — Autorización de Firma Digital";
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        TopMost = true;
        ClientSize = new Size(410, 225);
        BackColor = Color.FromArgb(15, 23, 42);
        ForeColor = Color.White;

        var lblHeader = new Label
        {
            Text = "FIRMA DIGITAL CON DNIe (RENIEC)",
            Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
            ForeColor = Color.FromArgb(0, 191, 165),
            Location = new Point(20, 16),
            AutoSize = true
        };

        var lblInfo = new Label
        {
            Text = $"Titular: {signerName}\nDNI: {dni}\nDocumentos a firmar en este lote: {docCount}",
            Font = new Font("Segoe UI", 9f),
            ForeColor = Color.FromArgb(203, 213, 225),
            Location = new Point(20, 46),
            Size = new Size(370, 56)
        };

        var lblPin = new Label
        {
            Text = "Ingrese su PIN de Firma Digital (6 a 8 dígitos):",
            Font = new Font("Segoe UI", 9f, FontStyle.Bold),
            Location = new Point(20, 110),
            AutoSize = true
        };

        _pinBox = new TextBox
        {
            Location = new Point(20, 134),
            Size = new Size(368, 28),
            Font = new Font("Segoe UI", 11f, FontStyle.Bold),
            UseSystemPasswordChar = true,
            MaxLength = 12
        };

        var btnCancel = new Button
        {
            Text = "Cancelar",
            DialogResult = DialogResult.Cancel,
            Location = new Point(208, 176),
            Size = new Size(85, 32),
            BackColor = Color.FromArgb(51, 65, 85),
            FlatStyle = FlatStyle.Flat
        };

        var btnSign = new Button
        {
            Text = "Firmar Ahora",
            DialogResult = DialogResult.OK,
            Location = new Point(303, 176),
            Size = new Size(85, 32),
            BackColor = Color.FromArgb(0, 95, 135),
            FlatStyle = FlatStyle.Flat
        };

        AcceptButton = btnSign;
        CancelButton = btnCancel;

        Controls.AddRange(new Control[] { lblHeader, lblInfo, lblPin, _pinBox, btnCancel, btnSign });
        Shown += (_, _) => { Activate(); _pinBox.Focus(); };
    }
}