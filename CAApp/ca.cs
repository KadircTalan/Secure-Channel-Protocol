// CAApp - .NET 8 WinForms (single-file UI, no designer)
// Özellikler:
// - CA RSA anahtar üretme/yükleme
// - TCP sunucu açma (Port üzerinden CERT_REQ bekler)
// - Basitleştirilmiş sertifika üretme + CA private key ile imzalama (RSA-PSS + SHA-256)
// NOT: Bu proje "demo" amaçlı sade bir protokol uygular; gerçek X.509 detaylarının tamamı yok.

using System;
using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace CAApp;

internal static class Program
{
    [STAThread]
    static void Main()
    {
        // WinForms başlangıç ayarları
        ApplicationConfiguration.Initialize();

        // Ana formu çalıştır
        Application.Run(new CaForm());
    }
}

public sealed class CaForm : Form
{
    // =========================
    // UI CONTROLS
    // =========================

    private readonly TextBox _txtPort = new() { Width = 90, Text = "5050" };

    private readonly NumericUpDown _numValidityDays = new()
    {
        Minimum = 1,
        Maximum = 3650,
        Value = 365,
        Width = 90
    };

    private readonly Button _btnGenKeys = new() { Text = "Generate CA Keys", Width = 150, Height = 28 };
    private readonly Button _btnLoadKeys = new() { Text = "Load CA Keys", Width = 150, Height = 28 };
    private readonly Button _btnExportPub = new() { Text = "Export CA Public Key", Width = 170, Height = 28 };
    private readonly Button _btnStart = new() { Text = "Start Server", Width = 150, Height = 28 };
    private readonly Button _btnStop = new() { Text = "Stop Server", Width = 150, Height = 28, Enabled = false };

    private readonly TextBox _log = new()
    {
        Multiline = true,
        ScrollBars = ScrollBars.Vertical,
        ReadOnly = true,
        Dock = DockStyle.Fill
    };

    // Üst panel (kontrollerin bulunduğu alan)
    private readonly FlowLayoutPanel _top = new();

    // =========================
    // SERVER STATE
    // =========================

    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private RSA? _caRsa;

    // =========================
    // FILES
    // =========================

    private const string CaPrivateKeyFile = "ca_private_pkcs8.b64";
    private const string CaPublicKeyFile = "ca_public_spki.b64";

    public CaForm()
    {
        // =========================
        // FORM AYARLARI
        // =========================

        // KRİTİK: DPI/ölçekleme kaynaklı ilk açılış "kayık" çizimleri azaltır
        AutoScaleMode = AutoScaleMode.Dpi;

        Text = "CA (Certificate Authority) - BIM437";
        Width = 980;
        Height = 650;
        StartPosition = FormStartPosition.CenterScreen;
        MinimumSize = new System.Drawing.Size(860, 520);

        // =========================
        // UI KURULUM (Kayma önlemek için layout paketleme)
        // =========================

        SuspendLayout();

        // Üst panel ayarları
        _top.Dock = DockStyle.Top;
        _top.Height = 110;                 // İki satıra rahat bölünsün diye biraz yüksek
        _top.Padding = new Padding(10);
        _top.AutoSize = false;
        _top.WrapContents = true;          // Ekrana sığmazsa alt satıra geçsin
        _top.FlowDirection = FlowDirection.LeftToRight;

        // Daha düzgün hizalama için kontrollerin marginlerini sabitleyelim
        // (İŞLEV DEĞİL, SADECE GÖRÜNÜM)
        var m = new Padding(8, 6, 8, 6);
        _txtPort.Margin = m;
        _numValidityDays.Margin = m;
        _btnGenKeys.Margin = m;
        _btnLoadKeys.Margin = m;
        _btnExportPub.Margin = m;
        _btnStart.Margin = m;
        _btnStop.Margin = m;

        // Etiketler (Label) - küçük padding ile düzgün dikey hizalama
        var lblPort = new Label { Text = "Port:", AutoSize = true, Padding = new Padding(0, 7, 0, 0), Margin = new Padding(0, 6, 0, 0) };
        var lblValidity = new Label { Text = "Validity (days):", AutoSize = true, Padding = new Padding(0, 7, 0, 0), Margin = new Padding(12, 6, 0, 0) };

        // Kontrolleri ekle
        _top.SuspendLayout();

        _top.Controls.Add(lblPort);
        _top.Controls.Add(_txtPort);

        _top.Controls.Add(lblValidity);
        _top.Controls.Add(_numValidityDays);

        _top.Controls.Add(_btnGenKeys);
        _top.Controls.Add(_btnLoadKeys);
        _top.Controls.Add(_btnExportPub);
        _top.Controls.Add(_btnStart);
        _top.Controls.Add(_btnStop);

        _top.ResumeLayout(true);

        Controls.Add(_log);
        Controls.Add(_top);

        // Event bağlama (işlev aynı)
        _btnGenKeys.Click += (_, __) => GenerateKeys();
        _btnLoadKeys.Click += (_, __) => LoadKeys();
        _btnExportPub.Click += (_, __) => ExportPublicKey();
        _btnStart.Click += async (_, __) => await StartServerAsync();
        _btnStop.Click += (_, __) => StopServer();

        FormClosing += (_, __) => StopServer();

        ResumeLayout(true);

        // =========================
        // KRİTİK: İLK AÇILIŞTA KAYIK GÖRÜNÜM DÜZELTME
        // "Tıklayınca düzeliyor" = yeniden layout/paint tetikleniyor demek.
        // Burada form ilk gösterildiğinde bir kere zorla layout + repaint yapıyoruz.
        // =========================
        Shown += (_, __) =>
        {
            BeginInvoke(new Action(() =>
            {
                _top.PerformLayout();
                PerformLayout();

                Invalidate(true);
                Update();
            }));
        };

        Log("CA App ready. Generate or load keys, then start server.");
    }

    // =========================
    // LOG YAZDIRMA
    // =========================
    private void Log(string msg)
    {
        // KRİTİK: UI sadece UI thread’inden güncellenir
        if (InvokeRequired)
        {
            BeginInvoke(new Action(() => Log(msg)));
            return;
        }

        _log.AppendText($"[{DateTime.Now:HH:mm:ss}] {msg}{Environment.NewLine}");
    }

    // =========================
    // BUTTON: Generate CA Keys
    // =========================
    private void GenerateKeys()
    {
        try
        {
            // Eski RSA varsa kapat
            _caRsa?.Dispose();

            // CA için RSA 3072-bit anahtar çifti üret
            _caRsa = RSA.Create(3072);

            // Private key: PKCS#8  |  Public key: SubjectPublicKeyInfo (SPKI)
            var priv = _caRsa.ExportPkcs8PrivateKey();
            var pub = _caRsa.ExportSubjectPublicKeyInfo();

            // Demo amaçlı Base64 olarak dosyaya yaz
            File.WriteAllText(CaPrivateKeyFile, Convert.ToBase64String(priv));
            File.WriteAllText(CaPublicKeyFile, Convert.ToBase64String(pub));

            Log($"Generated CA RSA-3072 keys and saved to:\n- {CaPrivateKeyFile}\n- {CaPublicKeyFile}");
        }
        catch (Exception ex)
        {
            Log("ERROR generating keys: " + ex.Message);
        }
    }

    // =========================
    // BUTTON: Load CA Keys
    // =========================
    private void LoadKeys()
    {
        try
        {
            if (!File.Exists(CaPrivateKeyFile))
            {
                Log($"ERROR: {CaPrivateKeyFile} not found. Generate keys first.");
                return;
            }

            // Dosyadan Base64 private key oku
            var privB64 = File.ReadAllText(CaPrivateKeyFile).Trim();
            var privBytes = Convert.FromBase64String(privB64);

            // RSA instance oluştur ve private key’i import et
            _caRsa?.Dispose();
            _caRsa = RSA.Create();
            _caRsa.ImportPkcs8PrivateKey(privBytes, out _);

            Log($"Loaded CA private key from {CaPrivateKeyFile}");
        }
        catch (Exception ex)
        {
            Log("ERROR loading keys: " + ex.Message);
        }
    }

    // =========================
    // BUTTON: Export CA Public Key
    // =========================
    private void ExportPublicKey()
    {
        try
        {
            if (_caRsa is null)
            {
                Log("ERROR: CA key not loaded. Generate or load keys first.");
                return;
            }

            // CA public key’i tekrar dışarı aktar
            var pub = _caRsa.ExportSubjectPublicKeyInfo();
            File.WriteAllText(CaPublicKeyFile, Convert.ToBase64String(pub));

            Log($"Exported CA public key to {CaPublicKeyFile}");
        }
        catch (Exception ex)
        {
            Log("ERROR exporting public key: " + ex.Message);
        }
    }

    // =========================
    // BUTTON: Start Server
    // =========================
    private async Task StartServerAsync()
    {
        if (_listener != null)
        {
            Log("Server already running.");
            return;
        }

        // KRİTİK: CA PRIVATE KEY YOKSA SERTİFİKA İMZALANAMAZ
        if (_caRsa is null)
        {
            Log("ERROR: CA key not loaded. Generate or load keys first.");
            return;
        }

        if (!int.TryParse(_txtPort.Text.Trim(), out int port) || port < 1 || port > 65535)
        {
            Log("ERROR: Invalid port.");
            return;
        }

        _cts = new CancellationTokenSource();

        // Belirlenen portta TCP dinleyici
        _listener = new TcpListener(IPAddress.Any, port);

        try
        {
            _listener.Start();
        }
        catch (Exception ex)
        {
            Log("ERROR starting listener: " + ex.Message);
            _listener = null;
            _cts.Dispose();
            _cts = null;
            return;
        }

        // UI durumu
        _btnStart.Enabled = false;
        _btnStop.Enabled = true;

        Log($"Server started on port {port}. Waiting for CERT_REQ...");

        try
        {
            // Sunucu loop: stop edilene kadar client kabul et
            while (!_cts.IsCancellationRequested)
            {
                // KRİTİK: Yeni client bağlantısını bekle
                var client = await _listener.AcceptTcpClientAsync(_cts.Token);

                // Her client isteğini ayrı Task ile işle (eş zamanlı istekler için)
                _ = Task.Run(() => HandleClientAsync(client, _cts.Token));
            }
        }
        catch (OperationCanceledException)
        {
            // StopServer() çalışınca normal
        }
        catch (Exception ex)
        {
            Log("ERROR in accept loop: " + ex.Message);
        }
    }

    // =========================
    // BUTTON: Stop Server
    // =========================
    private void StopServer()
    {
        try
        {
            _cts?.Cancel();
            _listener?.Stop();
        }
        catch
        {
            // demo: sessiz geç
        }
        finally
        {
            _listener = null;
            _cts?.Dispose();
            _cts = null;

            _btnStart.Enabled = true;
            _btnStop.Enabled = false;

            Log("Server stopped.");
        }
    }

    // =========================
    // CLIENT REQUEST HANDLER
    // =========================
    private async Task HandleClientAsync(TcpClient tcp, CancellationToken ct)
    {
        var remote = tcp.Client.RemoteEndPoint?.ToString() ?? "unknown";
        Log($"Client connected: {remote}");

        try
        {
            using (tcp)
            using (var ns = tcp.GetStream())
            {
                // Demo: tek request al, tek response dön
                var reqJson = await NetFraming.ReadFrameAsStringAsync(ns, ct);
                Log($"RX from {remote}: {Truncate(reqJson, 220)}");

                // JSON: Envelope<CsrRequest> bekleniyor
                var req = JsonSerializer.Deserialize<Envelope<CsrRequest>>(reqJson, JsonOpt.Strict);

                if (req is null ||
                    !string.Equals(req.Type, "CERT_REQ", StringComparison.OrdinalIgnoreCase) ||
                    req.Payload is null)
                {
                    await SendErrorAsync(ns, "Invalid request. Expected Type=CERT_REQ", ct);
                    return;
                }

                // KRİTİK: CA private key var mı tekrar kontrol (paralel isteklerde güvenli)
                if (_caRsa is null)
                {
                    await SendErrorAsync(ns, "CA key not loaded.", ct);
                    return;
                }

                var csr = req.Payload;

                // CSR içeriği kontrolü
                if (string.IsNullOrWhiteSpace(csr.SubjectId) || string.IsNullOrWhiteSpace(csr.PublicKeySpkiBase64))
                {
                    await SendErrorAsync(ns, "Missing SubjectId or PublicKeySpkiBase64.", ct);
                    return;
                }

                // -------------------------
                // 1) SPKI Base64 doğrulama
                // -------------------------
                byte[] subjectSpki;
                try
                {
                    subjectSpki = Convert.FromBase64String(csr.PublicKeySpkiBase64.Trim());
                }
                catch
                {
                    await SendErrorAsync(ns, "PublicKeySpkiBase64 is not valid base64.", ct);
                    return;
                }

                // -------------------------
                // 2) SPKI gerçekten RSA mı? (sanity check)
                // -------------------------
                try
                {
                    using var tmp = RSA.Create();
                    tmp.ImportSubjectPublicKeyInfo(subjectSpki, out _);
                }
                catch
                {
                    await SendErrorAsync(ns, "PublicKeySpkiBase64 is not a valid RSA SPKI.", ct);
                    return;
                }

                // -------------------------
                // 3) Validity (geçerlilik tarihleri)
                // -------------------------
                var days = (int)_numValidityDays.Value;
                var now = DateTimeOffset.UtcNow;
                var notBefore = now;
                var notAfter = now.AddDays(days);

                // İmzalanacak "unsigned" sertifika alanları
                var certUnsigned = new CertificateUnsigned
                {
                    SubjectId = csr.SubjectId.Trim(),
                    SubjectPublicKeyAlgorithm = csr.PublicKeyAlgorithm?.Trim() ?? "RSA",
                    SubjectPublicKeySpkiBase64 = Convert.ToBase64String(subjectSpki),
                    ValidNotBeforeUtc = notBefore.ToString("O"),
                    ValidNotAfterUtc = notAfter.ToString("O"),
                    SerialNumber = Guid.NewGuid().ToString("N")
                };

                // Canonical JSON: imzalanan alanların JSON'u
                // KRİTİK: CLIENT DOĞRULAMA YAPARKEN AYNI BYTE DİZİSİ ÜZERİNDEN VERIFY ETMELİ
                var unsignedJson = JsonSerializer.Serialize(certUnsigned, JsonOpt.Strict);

                // -------------------------
                // 4) CA imzası üret
                // -------------------------
                var data = Encoding.UTF8.GetBytes(unsignedJson);

                // KRİTİK: CA PRIVATE KEY İLE RSA-PSS + SHA-256 İMZA
                var sig = _caRsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

                // Signed certificate (imza alanları eklenmiş)
                var cert = new CertificateSigned
                {
                    SubjectId = certUnsigned.SubjectId,
                    SubjectPublicKeyAlgorithm = certUnsigned.SubjectPublicKeyAlgorithm,
                    SubjectPublicKeySpkiBase64 = certUnsigned.SubjectPublicKeySpkiBase64,
                    ValidNotBeforeUtc = certUnsigned.ValidNotBeforeUtc,
                    ValidNotAfterUtc = certUnsigned.ValidNotAfterUtc,
                    SerialNumber = certUnsigned.SerialNumber,
                    CaSignatureAlgorithm = "RSA-PSS-SHA256",
                    CaSignatureBase64 = Convert.ToBase64String(sig)
                };

                // CA public key'i de client'a veriyoruz (demo için kolaylık)
                var caPub = Convert.ToBase64String(_caRsa.ExportSubjectPublicKeyInfo());

                // Response envelope
                var res = new Envelope<CertResponse>
                {
                    Type = "CERT_RES",
                    Payload = new CertResponse
                    {
                        Certificate = cert,
                        CaPublicKeySpkiBase64 = caPub
                    }
                };

                // TCP frame olarak gönder
                var resJson = JsonSerializer.Serialize(res, JsonOpt.Strict);
                await NetFraming.WriteFrameAsync(ns, resJson, ct);

                Log($"Issued cert for '{cert.SubjectId}' (serial {cert.SerialNumber}) to {remote}");
            }
        }
        catch (OperationCanceledException)
        {
            // Stop sırasında normal
        }
        catch (Exception ex)
        {
            Log($"ERROR handling {remote}: {ex.Message}");
        }
        finally
        {
            Log($"Client disconnected: {remote}");
        }
    }

    private static async Task SendErrorAsync(NetworkStream ns, string message, CancellationToken ct)
    {
        var err = new Envelope<ErrorResponse>
        {
            Type = "ERROR",
            Payload = new ErrorResponse { Message = message }
        };

        var json = JsonSerializer.Serialize(err, JsonOpt.Strict);
        await NetFraming.WriteFrameAsync(ns, json, ct);
    }

    private static string Truncate(string s, int max)
        => s.Length <= max ? s : s.Substring(0, max) + "...";
}

// =========================
// PROTOCOL MODELS
// =========================

public sealed class Envelope<T>
{
    public string Type { get; set; } = "";
    public T? Payload { get; set; }
}

public sealed class CsrRequest
{
    public string SubjectId { get; set; } = "";
    public string? PublicKeyAlgorithm { get; set; } = "RSA";
    public string PublicKeySpkiBase64 { get; set; } = "";
}

public sealed class CertResponse
{
    public CertificateSigned? Certificate { get; set; }
    public string? CaPublicKeySpkiBase64 { get; set; }
}

public sealed class ErrorResponse
{
    public string Message { get; set; } = "";
}

// İmzalanan "unsigned" alanlar (property sırası önemli)
public sealed class CertificateUnsigned
{
    public string SubjectId { get; set; } = "";
    public string SubjectPublicKeyAlgorithm { get; set; } = "RSA";
    public string SubjectPublicKeySpkiBase64 { get; set; } = "";
    public string ValidNotBeforeUtc { get; set; } = "";
    public string ValidNotAfterUtc { get; set; } = "";
    public string SerialNumber { get; set; } = "";
}

// Signed cert: imza alanları dahil
public sealed class CertificateSigned
{
    public string SubjectId { get; set; } = "";
    public string SubjectPublicKeyAlgorithm { get; set; } = "RSA";
    public string SubjectPublicKeySpkiBase64 { get; set; } = "";
    public string ValidNotBeforeUtc { get; set; } = "";
    public string ValidNotAfterUtc { get; set; } = "";
    public string SerialNumber { get; set; } = "";

    public string CaSignatureAlgorithm { get; set; } = "RSA-PSS-SHA256";
    public string CaSignatureBase64 { get; set; } = "";
}

// =========================
// JSON OPTIONS
// =========================
public static class JsonOpt
{
    public static readonly JsonSerializerOptions Strict = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = false
    };
}

// =========================
// TCP FRAMING
// 4-byte big-endian length prefix + UTF8 JSON
// =========================
public static class NetFraming
{
    public static async Task WriteFrameAsync(NetworkStream ns, string json, CancellationToken ct)
    {
        // JSON'u byte'a çevir
        var data = Encoding.UTF8.GetBytes(json);

        // 4-byte length prefix (big-endian)
        byte[] lenBuf = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(lenBuf, data.Length);

        // Önce uzunluk sonra veri
        await ns.WriteAsync(lenBuf, ct);
        await ns.WriteAsync(data, ct);
        await ns.FlushAsync(ct);
    }

    public static async Task<string> ReadFrameAsStringAsync(NetworkStream ns, CancellationToken ct)
    {
        // 4 byte length oku
        var lenBuf = await ReadExactAsync(ns, 4, ct);
        int len = BinaryPrimitives.ReadInt32BigEndian(lenBuf);

        // KRİTİK: saçma/büyük boyutlar bloklansın
        if (len <= 0 || len > 10_000_000)
            throw new InvalidDataException("Invalid frame length.");

        // JSON payload'ı oku
        var data = await ReadExactAsync(ns, len, ct);
        return Encoding.UTF8.GetString(data);
    }

    private static async Task<byte[]> ReadExactAsync(NetworkStream ns, int n, CancellationToken ct)
    {
        byte[] buffer = new byte[n];
        int read = 0;

        // n byte tamamlanana kadar oku
        while (read < n)
        {
            int r = await ns.ReadAsync(buffer, read, n - read, ct);
            if (r == 0) throw new EndOfStreamException();
            read += r;
        }

        return buffer;
    }
}
