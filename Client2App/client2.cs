// Client2App - Responder (B) - .NET 8 WinForms (single-file UI, no designer)
// - CA'dan sertifika ister (Adım 1)
// - Client1'i dinler, sertifika değişimi yapar, Step 2 (Km) ve Step 3 (Ks) handshake uygular
// - Handshake sonrası bağlantıyı açık tutar, Ks ile AES-GCM şifreli mesajlaşır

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

namespace Client2App;

internal static class Program
{
    [STAThread]
    static void Main()
    {
        ApplicationConfiguration.Initialize();
        Application.Run(new Client2Form());
    }
}

public sealed class Client2Form : Form
{
    // =========================================================
    // UI KONTROLLERİ
    // =========================================================

    // CA bilgileri
    private readonly TextBox _txtCaIp = new() { Width = 170, Text = "" };              // DEFAULT BOŞ
    private readonly TextBox _txtCaPort = new() { Width = 80, Text = "5050" };
    private readonly TextBox _txtSubjectId = new() { Width = 160, Text = "Client2" };

    // Sertifika/anahtar butonları
    private readonly Button _btnGenKeys = new() { Text = "Generate Client Keys", Width = 170 };
    private readonly Button _btnLoadKeys = new() { Text = "Load Client Keys", Width = 150 };
    private readonly Button _btnReqCert = new() { Text = "Request Certificate", Width = 170 };
    private readonly Button _btnVerifyCert = new() { Text = "Verify Certificate", Width = 150 };

    // Listener
    private readonly TextBox _txtListenPort = new() { Width = 90, Text = "6060" };
    private readonly Button _btnStartListener = new() { Text = "Start Listener", Width = 140 };
    private readonly Button _btnStopListener = new() { Text = "Stop Listener", Width = 140, Enabled = false };

    // Mesajlaşma
    private readonly TextBox _txtMsg = new() { Width = 260, Text = "Merhaba Client1" };
    private readonly Button _btnSendMsg = new() { Text = "Send Msg", Width = 110 };

    // Log
    private readonly TextBox _log = new()
    {
        Multiline = true,
        ScrollBars = ScrollBars.Vertical,
        ReadOnly = true,
        Dock = DockStyle.Fill
    };

    // =========================================================
    // KRİPTO / SERTİFİKA / OTURUM DURUMU
    // =========================================================

    private RSA? _clientRsa;
    private CertificateSigned? _myCert;
    private string? _caPubSpkiB64; // CA public key SPKI

    private RSA? _peerRsaPub;      // Client1 public key (verified cert içinden)
    private string? _peerId;

    private byte[]? _km; // master key (Km)
    private byte[]? _ks; // session key (Ks)

    private TcpClient? _activeTcp;
    private NetworkStream? _activeStream;

    private long _rxCtr = -1;
    private long _txCtr = 0;

    // Listener
    private TcpListener? _listener;
    private CancellationTokenSource? _listenerCts;

    // Dosyalar
    private const string ClientPrivateKeyFile = "client2_private_pkcs8.b64";
    private const string ClientPublicKeyFile = "client2_public_spki.b64";
    private const string ClientCertFile = "client2_cert.json";
    private const string CaPubFile = "ca_public_spki_from_ca.b64";

    public Client2Form()
    {
        Text = "Client2 (Responder) - BIM437";
        Width = 1180;
        Height = 760;

        // “Uygulama minicik olup UI'yi dağıtmasın” diye
        MinimumSize = new System.Drawing.Size(950, 560);

        // DPI kaynaklı “ilk açılışta kayık” hissini azaltır
        AutoScaleMode = AutoScaleMode.Dpi;

        // PLACEHOLDER: textbox boşken soluk rehber metin
        _txtCaIp.PlaceholderText = "CA IPv4 girin";

        // İstersen demo için buradan hızlıca basarsın (şu an İSTEMİYORSUN, o yüzden kapalı)
        // _txtCaIp.Text = "192.168.1.100";

        // =========================================================
        // ÜST PANEL (2 SATIR) - TABLELAYOUT İLE SAĞLAM HİZA
        // =========================================================
        var topPanel = new Panel
        {
            Dock = DockStyle.Top,
            Height = 92,
            Padding = new Padding(10)
        };

        var row1 = BuildRow1();
        var row2 = BuildRow2();

        topPanel.Controls.Add(row2);
        topPanel.Controls.Add(row1);

        Controls.Add(_log);
        Controls.Add(topPanel);

        // “Tıklayınca düzeliyor” mevzusu: ilk çizimde layout’u bir kere zorla
        Shown += (_, __) =>
        {
            BeginInvoke(new Action(() =>
            {
                row1.PerformLayout();
                row2.PerformLayout();
                topPanel.PerformLayout();
                PerformLayout();
                Invalidate(true);
            }));
        };

        // =========================================================
        // EVENTLER
        // =========================================================
        _btnGenKeys.Click += (_, __) => GenerateKeys();
        _btnLoadKeys.Click += (_, __) => LoadKeys();
        _btnReqCert.Click += async (_, __) => await RequestCertificateAsync();
        _btnVerifyCert.Click += (_, __) => VerifyMyCertificate();

        _btnStartListener.Click += async (_, __) => await StartListenerAsync();
        _btnStopListener.Click += (_, __) => StopListener();

        _btnSendMsg.Click += async (_, __) =>
        {
            try
            {
                // KS OLMADAN MESAJLAŞMA YOK
                if (_ks is null || _activeStream is null)
                {
                    Log("Aktif oturum (Ks) yok veya bağlantı yok.");
                    return;
                }

                await SendMsgAsync(_activeStream, "Client2", _txtMsg.Text, _ks);
            }
            catch (Exception ex)
            {
                Log("Send Msg HATA: " + ex.Message);
            }
        };

        FormClosing += (_, __) => StopListener();

        Log("Client2 hazır. (1) CA'dan sertifika al. (2) Start Listener. Sonra Client1 bağlanacak.");
    }

    // ---------------- UI: Row builders ----------------

    private TableLayoutPanel BuildRow1()
    {
        // Row1: CA IP / Port / Subject + Generate / Load / Request
        var t = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            Height = 34,
            RowCount = 1,
            ColumnCount = 10,
            Margin = new Padding(0),
            Padding = new Padding(0)
        };

        t.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        // Kolonlar: label autosize, textbox fixed, buton fixed, en sonda %100 boşluk
        t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));    // CA IP:
        t.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 180));// txtCaIp
        t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));    // Port:
        t.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 80)); // txtCaPort
        t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));    // Subject:
        t.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 160));// txtSubject
        t.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 170));// btnGen
        t.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 150));// btnLoad
        t.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 170));// btnReq
        t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100)); // filler

        AddCell(t, MakeLabel("CA IP:"), 0);
        AddCell(t, _txtCaIp, 1, dockFill: true);

        AddCell(t, MakeLabel("Port:"), 2);
        AddCell(t, _txtCaPort, 3, dockFill: true);

        AddCell(t, MakeLabel("Subject ID:"), 4);
        AddCell(t, _txtSubjectId, 5, dockFill: true);

        AddCell(t, _btnGenKeys, 6, dockFill: true);
        AddCell(t, _btnLoadKeys, 7, dockFill: true);
        AddCell(t, _btnReqCert, 8, dockFill: true);

        // 9 filler boş
        return t;
    }

    private TableLayoutPanel BuildRow2()
    {
        // Row2: Verify + Listen Port + Start/Stop + Message + Send
        var t = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            Height = 34,
            RowCount = 1,
            ColumnCount = 9,
            Margin = new Padding(0),
            Padding = new Padding(0)
        };

        t.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        t.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 150)); // btnVerify
        t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));      // Listen Port:
        t.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 90));  // txtListen
        t.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 140)); // btnStart
        t.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 140)); // btnStop
        t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));      // Message:
        t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));  // txtMsg (ESNEK)
        t.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 110)); // btnSend
        t.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 10));  // küçük boşluk

        AddCell(t, _btnVerifyCert, 0, dockFill: true);

        AddCell(t, MakeLabel("Listen Port:"), 1);
        AddCell(t, _txtListenPort, 2, dockFill: true);

        AddCell(t, _btnStartListener, 3, dockFill: true);
        AddCell(t, _btnStopListener, 4, dockFill: true);

        AddCell(t, MakeLabel("Message:"), 5);
        AddCell(t, _txtMsg, 6, dockFill: true);

        AddCell(t, _btnSendMsg, 7, dockFill: true);

        return t;
    }

    private static Label MakeLabel(string text) =>
        new()
        {
            Text = text,
            AutoSize = true,
            Padding = new Padding(0, 7, 6, 0),
            Margin = new Padding(6, 0, 6, 0),
            Anchor = AnchorStyles.Left
        };

    private static void AddCell(TableLayoutPanel t, Control c, int col, bool dockFill = false)
    {
        c.Margin = new Padding(6, 0, 6, 0);
        c.Anchor = AnchorStyles.Left;
        if (dockFill) c.Dock = DockStyle.Fill;
        t.Controls.Add(c, col, 0);
    }

    private void Log(string msg)
    {
        if (InvokeRequired) { BeginInvoke(new Action(() => Log(msg))); return; }
        _log.AppendText($"[{DateTime.Now:HH:mm:ss}] {msg}{Environment.NewLine}");
    }

    // =========================================================
    // ADIM 1: KEY + CERT
    // =========================================================

    private void GenerateKeys()
    {
        try
        {
            _clientRsa?.Dispose();
            _clientRsa = RSA.Create(3072);

            File.WriteAllText(ClientPrivateKeyFile, Convert.ToBase64String(_clientRsa.ExportPkcs8PrivateKey()));
            File.WriteAllText(ClientPublicKeyFile, Convert.ToBase64String(_clientRsa.ExportSubjectPublicKeyInfo()));

            Log($"Client2 RSA-3072 anahtarları oluşturuldu ve kaydedildi:\n- {ClientPrivateKeyFile}\n- {ClientPublicKeyFile}");
        }
        catch (Exception ex) { Log("ANAHTAR ÜRETİMİ HATA: " + ex.Message); }
    }

    private void LoadKeys()
    {
        try
        {
            if (!File.Exists(ClientPrivateKeyFile))
            {
                Log($"HATA: {ClientPrivateKeyFile} yok. Önce Generate.");
                return;
            }

            var privBytes = Convert.FromBase64String(File.ReadAllText(ClientPrivateKeyFile).Trim());
            _clientRsa?.Dispose();
            _clientRsa = RSA.Create();
            _clientRsa.ImportPkcs8PrivateKey(privBytes, out _);

            Log("Client2 private key yüklendi.");
        }
        catch (Exception ex) { Log("ANAHTAR YÜKLEME HATA: " + ex.Message); }
    }

    private async Task RequestCertificateAsync()
    {
        if (_clientRsa is null) { Log("HATA: Önce Load/Generate client keys."); return; }

        var caIp = _txtCaIp.Text.Trim();
        if (string.IsNullOrWhiteSpace(caIp)) { Log("HATA: CA IP boş olamaz."); return; }

        if (!int.TryParse(_txtCaPort.Text.Trim(), out int caPort)) { Log("HATA: CA port geçersiz."); return; }

        var subjectId = _txtSubjectId.Text.Trim();
        if (string.IsNullOrWhiteSpace(subjectId)) { Log("HATA: Subject ID boş olamaz."); return; }

        try
        {
            var csr = new Envelope<CsrRequest>
            {
                Type = "CERT_REQ",
                Payload = new CsrRequest
                {
                    SubjectId = subjectId,
                    PublicKeyAlgorithm = "RSA",
                    PublicKeySpkiBase64 = Convert.ToBase64String(_clientRsa.ExportSubjectPublicKeyInfo())
                }
            };

            using var tcp = new TcpClient();
            Log($"CA'ya bağlanılıyor: {caIp}:{caPort} ...");
            await tcp.ConnectAsync(caIp, caPort);
            using var ns = tcp.GetStream();

            await NetFraming.WriteFrameAsync(ns, JsonSerializer.Serialize(csr, JsonOpt.Strict), CancellationToken.None);

            var resJson = await NetFraming.ReadFrameAsStringAsync(ns, CancellationToken.None);

            var peek = JsonSerializer.Deserialize<Envelope<JsonElement>>(resJson, JsonOpt.Strict);
            if (peek is null) { Log("HATA: CA boş cevap."); return; }

            if (string.Equals(peek.Type, "ERROR", StringComparison.OrdinalIgnoreCase))
            {
                var err = JsonSerializer.Deserialize<Envelope<ErrorResponse>>(resJson, JsonOpt.Strict);
                Log("CA ERROR: " + (err?.Payload?.Message ?? "unknown"));
                return;
            }

            var res = JsonSerializer.Deserialize<Envelope<CertResponse>>(resJson, JsonOpt.Strict);
            if (res?.Payload?.Certificate is null) { Log("HATA: Sertifika eksik."); return; }

            _myCert = res.Payload.Certificate;
            _caPubSpkiB64 = res.Payload.CaPublicKeySpkiBase64;

            File.WriteAllText(ClientCertFile, JsonSerializer.Serialize(_myCert, JsonOpt.Strict));
            if (!string.IsNullOrWhiteSpace(_caPubSpkiB64))
                File.WriteAllText(CaPubFile, _caPubSpkiB64);

            Log($"Sertifika kaydedildi: {ClientCertFile}");
            Log($"CA public key kaydedildi: {CaPubFile}");
        }
        catch (Exception ex)
        {
            Log("SERTİFİKA İSTEME HATA: " + ex.Message);
        }
    }

    private void VerifyMyCertificate()
    {
        try
        {
            if (_myCert is null && File.Exists(ClientCertFile))
                _myCert = JsonSerializer.Deserialize<CertificateSigned>(File.ReadAllText(ClientCertFile), JsonOpt.Strict);

            if (string.IsNullOrWhiteSpace(_caPubSpkiB64) && File.Exists(CaPubFile))
                _caPubSpkiB64 = File.ReadAllText(CaPubFile).Trim();

            if (_myCert is null) { Log("HATA: Sertifika yok."); return; }
            if (string.IsNullOrWhiteSpace(_caPubSpkiB64)) { Log("HATA: CA public key yok."); return; }

            // !!! EN KRİTİK KISIM: CA İMZA DOĞRULAMA + GEÇERLİLİK TARİHİ !!!
            bool ok = CertUtil.VerifyCertWithCa(_myCert, _caPubSpkiB64);
            Log($"Sertifika doğrulama: {(ok ? "OK ✅" : "FAIL ❌")}");
        }
        catch (Exception ex) { Log("SERTİFİKA DOĞRULAMA HATA: " + ex.Message); }
    }

    // =========================================================
    // LISTENER + ADIM 2/3 + MESAJLAŞMA
    // =========================================================

    private async Task StartListenerAsync()
    {
        if (_listener != null) { Log("Listener zaten çalışıyor."); return; }

        // Gerekirse diskten sertifika/CA pub yükle
        if (_myCert is null && File.Exists(ClientCertFile))
            _myCert = JsonSerializer.Deserialize<CertificateSigned>(File.ReadAllText(ClientCertFile), JsonOpt.Strict);

        if (string.IsNullOrWhiteSpace(_caPubSpkiB64) && File.Exists(CaPubFile))
            _caPubSpkiB64 = File.ReadAllText(CaPubFile).Trim();

        if (_clientRsa is null) { Log("HATA: Önce Load/Generate client keys."); return; }
        if (_myCert is null) { Log("HATA: Önce CA'dan sertifika al."); return; }
        if (string.IsNullOrWhiteSpace(_caPubSpkiB64)) { Log("HATA: CA public key eksik."); return; }

        if (!int.TryParse(_txtListenPort.Text.Trim(), out int port) || port < 1 || port > 65535)
        { Log("HATA: Listen port geçersiz."); return; }

        _listenerCts = new CancellationTokenSource();
        _listener = new TcpListener(IPAddress.Any, port);
        _listener.Start();

        _btnStartListener.Enabled = false;
        _btnStopListener.Enabled = true;

        Log($"Dinleniyor: {port}. Client1 bekleniyor...");

        try
        {
            while (!_listenerCts.IsCancellationRequested)
            {
                var tcp = await _listener.AcceptTcpClientAsync(_listenerCts.Token);
                _ = Task.Run(() => HandleClient1Async(tcp, _listenerCts.Token));
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { Log("Listener HATA: " + ex.Message); }
    }

    private void StopListener()
    {
        try
        {
            _listenerCts?.Cancel();
            _listener?.Stop();
        }
        catch { }
        finally
        {
            _listener = null;
            _listenerCts?.Dispose();
            _listenerCts = null;

            try { _activeStream?.Close(); } catch { }
            try { _activeTcp?.Close(); } catch { }
            _activeStream = null;
            _activeTcp = null;
            _rxCtr = -1;
            _txCtr = 0;

            _btnStartListener.Enabled = true;
            _btnStopListener.Enabled = false;

            Log("Listener durduruldu.");
        }
    }

    private async Task HandleClient1Async(TcpClient tcp, CancellationToken ct)
    {
        var remote = tcp.Client.RemoteEndPoint?.ToString() ?? "unknown";
        Log($"Client1 bağlandı: {remote}");

        try
        {
            // ÖNEMLİ: Handshake bitince bağlantıyı kapatmıyoruz -> mesajlaşma için açık kalıyor
            var ns = tcp.GetStream();

            // =====================================================
            // 0) CERT EXCHANGE
            // =====================================================
            var ex1Json = await NetFraming.ReadFrameAsStringAsync(ns, ct);
            var ex1 = JsonSerializer.Deserialize<Envelope<CertExchange>>(ex1Json, JsonOpt.Strict);
            if (ex1?.Payload?.Certificate is null || !string.Equals(ex1.Type, "CERT_EX", StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("CERT_EX bekleniyordu.");

            var client1Cert = ex1.Payload.Certificate;

            // !!! PEER SERTİFİKASI CA İLE DOĞRULANMAZSA HANDSHAKE BİTMELİ !!!
            if (!CertUtil.VerifyCertWithCa(client1Cert, _caPubSpkiB64!))
                throw new CryptographicException("Client1 sertifikası CA doğrulamasından geçemedi.");

            _peerId = client1Cert.SubjectId;
            _peerRsaPub?.Dispose();
            _peerRsaPub = CertUtil.ExtractSubjectRsa(client1Cert);

            Log($"CERT_EX OK. Peer={_peerId}");

            var exRes = new Envelope<CertExchange>
            {
                Type = "CERT_EX_RES",
                Payload = new CertExchange { Certificate = _myCert! }
            };
            await NetFraming.WriteFrameAsync(ns, JsonSerializer.Serialize(exRes, JsonOpt.Strict), ct);

            // =====================================================
            // STEP 2: Km (MASTER KEY) OLUŞTURMA
            // =====================================================

            // (1) A -> B : E(PUb, [N1 || IDA])
            var m21Json = await NetFraming.ReadFrameAsStringAsync(ns, ct);
            var m21 = JsonSerializer.Deserialize<Envelope<RsaBlob>>(m21Json, JsonOpt.Strict);
            if (m21?.Payload is null || m21.Type != "M2_1") throw new InvalidDataException("M2_1 bekleniyordu.");

            var p1 = RsaUtil.DecryptOaep(_clientRsa!, Convert.FromBase64String(m21.Payload.B64));
            var (n1, ida) = ProtoCodec.Decode_N1_ID(p1);
            Log($"Step2(1) alındı IDA={ida}, N1={Convert.ToHexString(n1)}");

            // (2) B -> A : E(PUa, [N1 || N2])
            var n2 = RandomNumberGenerator.GetBytes(16);
            var p2 = ProtoCodec.Encode_N1_N2(n1, n2);
            var enc2 = RsaUtil.EncryptOaep(_peerRsaPub!, p2);
            await NetFraming.WriteFrameAsync(ns, JsonSerializer.Serialize(new Envelope<RsaBlob>
            {
                Type = "M2_2",
                Payload = new RsaBlob { B64 = Convert.ToBase64String(enc2) }
            }, JsonOpt.Strict), ct);

            // (3) A -> B : E(PUb, N2)
            var m23Json = await NetFraming.ReadFrameAsStringAsync(ns, ct);
            var m23 = JsonSerializer.Deserialize<Envelope<RsaBlob>>(m23Json, JsonOpt.Strict);
            if (m23?.Payload is null || m23.Type != "M2_3") throw new InvalidDataException("M2_3 bekleniyordu.");

            var gotN2 = RsaUtil.DecryptOaep(_clientRsa!, Convert.FromBase64String(m23.Payload.B64));
            if (!CryptographicOperations.FixedTimeEquals(gotN2, n2))
                throw new CryptographicException("Step2(3) N2 uyuşmuyor.");
            Log("Step2(3) N2 OK.");

            // (4) A -> B : E(PUb, E(PRa, Km))  (pratik: RSA(Ktmp) + AES-GCM(Ktmp, Km||SigA(Km)))
            var m24Json = await NetFraming.ReadFrameAsStringAsync(ns, ct);
            var m24 = JsonSerializer.Deserialize<Envelope<HybridBlob>>(m24Json, JsonOpt.Strict);
            if (m24?.Payload is null || m24.Type != "M2_4") throw new InvalidDataException("M2_4 bekleniyordu.");

            var ktmp = RsaUtil.DecryptOaep(_clientRsa!, Convert.FromBase64String(m24.Payload.RsaKeyEncB64));
            var plaintext = SymUtil.DecryptGcm(ktmp,
                Convert.FromBase64String(m24.Payload.NonceB64),
                Convert.FromBase64String(m24.Payload.CipherB64),
                Convert.FromBase64String(m24.Payload.TagB64),
                aad: null);

            var (km, sig) = ProtoCodec.Decode_Km_Sig(plaintext);

            // !!! İMZA DOĞRULAMA: “Km'yi Client1 üretti” KANITIDIR !!!
            bool sigOk = _peerRsaPub!.VerifyData(km, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            if (!sigOk) throw new CryptographicException("Client1 Km imzası geçersiz.");

            _km = km;
            Log($"Master key Km oluşturuldu ✅  Km(Base64)={Convert.ToBase64String(_km)}");

            // =====================================================
            // STEP 3: Ks (SESSION KEY) OLUŞTURMA
            // =====================================================

            // (1) A -> B : IDA || N1s (plain)
            var s31Json = await NetFraming.ReadFrameAsStringAsync(ns, ct);
            var s31 = JsonSerializer.Deserialize<Envelope<PlainIdNonce>>(s31Json, JsonOpt.Strict);
            if (s31?.Payload is null || s31.Type != "S3_1") throw new InvalidDataException("S3_1 bekleniyordu.");

            var ida2 = s31.Payload.Id;
            var n1s = Convert.FromBase64String(s31.Payload.NonceB64);
            Log($"Step3(1) alındı IDA={ida2}, N1s={Convert.ToHexString(n1s)}");

            // (2) B -> A : E(Km, [Ks || IDA || IDB || f(N1s) || N2s])
            _ks = RandomNumberGenerator.GetBytes(32);
            var n2s = RandomNumberGenerator.GetBytes(16);
            var fn1 = SymUtil.F(n1s);

            var pS32 = ProtoCodec.Encode_S3_Payload(_ks, ida2, _myCert!.SubjectId, fn1, n2s);
            var encS32 = SymUtil.EncryptGcm(_km!, pS32, aad: null);

            await NetFraming.WriteFrameAsync(ns, JsonSerializer.Serialize(new Envelope<GcmBlob>
            {
                Type = "S3_2",
                Payload = encS32
            }, JsonOpt.Strict), ct);

            // (3) A -> B : E(Ks, f(N2s))
            var s33Json = await NetFraming.ReadFrameAsStringAsync(ns, ct);
            var s33 = JsonSerializer.Deserialize<Envelope<GcmBlob>>(s33Json, JsonOpt.Strict);
            if (s33?.Payload is null || s33.Type != "S3_3") throw new InvalidDataException("S3_3 bekleniyordu.");

            var pt33 = SymUtil.DecryptGcm(_ks!,
                Convert.FromBase64String(s33.Payload.NonceB64),
                Convert.FromBase64String(s33.Payload.CipherB64),
                Convert.FromBase64String(s33.Payload.TagB64),
                aad: null);

            var fn2Got = pt33;
            var fn2 = SymUtil.F(n2s);

            if (!CryptographicOperations.FixedTimeEquals(fn2Got, fn2))
                throw new CryptographicException("Step3(3) f(N2) uyuşmuyor.");

            Log($"Session key Ks oluşturuldu ✅  Ks(Base64)={Convert.ToBase64String(_ks)}");
            Log("Handshake COMPLETE ✅");
            Log("Artık Ks ile MSG frame’leri gönderilebilir.");

            // Aktif bağlantı: mesajlaşma için sakla
            _activeTcp = tcp;
            _activeStream = ns;
            _rxCtr = -1;
            _txCtr = 0;

            // Bağlantı kopana kadar mesaj döngüsü
            await MsgLoopAsync(ns, ct);
        }
        catch (Exception ex)
        {
            Log("HANDSHAKE/SESSION HATA: " + ex.Message);
        }
        finally
        {
            try { tcp.Close(); } catch { }
            _activeStream = null;
            _activeTcp = null;
            _rxCtr = -1;
            _txCtr = 0;

            Log($"Client1 bağlantısı koptu: {remote}");
        }
    }

    private async Task MsgLoopAsync(NetworkStream ns, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            string json;
            try { json = await NetFraming.ReadFrameAsStringAsync(ns, ct); }
            catch { return; }

            var peek = JsonSerializer.Deserialize<Envelope<JsonElement>>(json, JsonOpt.Strict);
            if (peek is null) continue;

            if (peek.Type == "MSG")
            {
                var env = JsonSerializer.Deserialize<Envelope<MsgEnc>>(json, JsonOpt.Strict)!;
                var m = env.Payload!;
                if (_ks is null) { Log("MSG geldi ama Ks null."); continue; }

                // !!! REPLAY / OUT-OF-ORDER KORUMASI !!!
                if (m.Ctr <= _rxCtr)
                {
                    Log($"REPLAY/OUT-OF-ORDER BLOCKED. ctr={m.Ctr}, last={_rxCtr}");
                    continue;
                }

                var nonce = Convert.FromBase64String(m.NonceB64);
                var cipher = Convert.FromBase64String(m.CipherB64);
                var tag = Convert.FromBase64String(m.TagB64);

                // AAD: gönderen + sayaç (CTR) -> MESAJ BAĞLAMINI KORUR
                var aad = Encoding.UTF8.GetBytes($"{m.From}|{m.Ctr}");
                var pt = SymUtil.DecryptGcm(_ks, nonce, cipher, tag, aad);

                _rxCtr = m.Ctr;
                Log($"MSG from {m.From} ctr={m.Ctr} => {Encoding.UTF8.GetString(pt)}");

                var ack = new Envelope<MsgAck>
                {
                    Type = "MSG_ACK",
                    Payload = new MsgAck { Ctr = m.Ctr, Info = "OK" }
                };
                await NetFraming.WriteFrameAsync(ns, JsonSerializer.Serialize(ack, JsonOpt.Strict), ct);
            }
            else if (peek.Type == "MSG_ACK")
            {
                var ack = JsonSerializer.Deserialize<Envelope<MsgAck>>(json, JsonOpt.Strict)!;
                Log($"ACK alındı ctr={ack.Payload!.Ctr} ({ack.Payload.Info})");
            }
            else
            {
                Log($"Bilinmeyen frame type: {peek.Type}");
            }
        }
    }

    private async Task SendMsgAsync(NetworkStream ns, string from, string text, byte[] ks)
    {
        long ctr = Interlocked.Increment(ref _txCtr);

        var pt = Encoding.UTF8.GetBytes(text);

        // AAD: “kim gönderdi + ctr” -> GCM doğrulamasında bağlamı sabitler
        var aad = Encoding.UTF8.GetBytes($"{from}|{ctr}");

        var g = SymUtil.EncryptGcm(ks, pt, aad);

        var env = new Envelope<MsgEnc>
        {
            Type = "MSG",
            Payload = new MsgEnc
            {
                Ctr = ctr,
                From = from,
                NonceB64 = g.NonceB64,
                CipherB64 = g.CipherB64,
                TagB64 = g.TagB64
            }
        };

        await NetFraming.WriteFrameAsync(ns, JsonSerializer.Serialize(env, JsonOpt.Strict), CancellationToken.None);
        Log($"MSG gönderildi ctr={ctr} (len={pt.Length})");
    }
}

// ---------------- Models / Utils ----------------

public sealed class Envelope<T> { public string Type { get; set; } = ""; public T? Payload { get; set; } }

public sealed class CsrRequest
{
    public string SubjectId { get; set; } = "";
    public string? PublicKeyAlgorithm { get; set; } = "RSA";
    public string PublicKeySpkiBase64 { get; set; } = "";
}

public sealed class CertResponse { public CertificateSigned? Certificate { get; set; } public string? CaPublicKeySpkiBase64 { get; set; } }
public sealed class ErrorResponse { public string Message { get; set; } = ""; }

public sealed class CertExchange { public CertificateSigned? Certificate { get; set; } }

public sealed class RsaBlob { public string B64 { get; set; } = ""; }

public sealed class HybridBlob
{
    public string RsaKeyEncB64 { get; set; } = ""; // RSA(PUb, Ktmp)
    public string NonceB64 { get; set; } = "";
    public string CipherB64 { get; set; } = "";
    public string TagB64 { get; set; } = "";
}

public sealed class PlainIdNonce
{
    public string Id { get; set; } = "";
    public string NonceB64 { get; set; } = "";
}

public sealed class GcmBlob
{
    public string NonceB64 { get; set; } = "";
    public string CipherB64 { get; set; } = "";
    public string TagB64 { get; set; } = "";
}

public sealed class MsgEnc
{
    public long Ctr { get; set; }
    public string From { get; set; } = "";
    public string NonceB64 { get; set; } = "";
    public string CipherB64 { get; set; } = "";
    public string TagB64 { get; set; } = "";
}

public sealed class MsgAck
{
    public long Ctr { get; set; }
    public string Info { get; set; } = "OK";
}

public sealed class CertificateUnsigned
{
    public string SubjectId { get; set; } = "";
    public string SubjectPublicKeyAlgorithm { get; set; } = "RSA";
    public string SubjectPublicKeySpkiBase64 { get; set; } = "";
    public string ValidNotBeforeUtc { get; set; } = "";
    public string ValidNotAfterUtc { get; set; } = "";
    public string SerialNumber { get; set; } = "";
}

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

public static class JsonOpt
{
    public static readonly JsonSerializerOptions Strict = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = false
    };
}

public static class NetFraming
{
    public static async Task WriteFrameAsync(NetworkStream ns, string json, CancellationToken ct)
    {
        var data = Encoding.UTF8.GetBytes(json);
        byte[] lenBuf = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(lenBuf, data.Length);
        await ns.WriteAsync(lenBuf, ct);
        await ns.WriteAsync(data, ct);
        await ns.FlushAsync(ct);
    }

    public static async Task<string> ReadFrameAsStringAsync(NetworkStream ns, CancellationToken ct)
    {
        var lenBuf = await ReadExactAsync(ns, 4, ct);
        int len = BinaryPrimitives.ReadInt32BigEndian(lenBuf);
        if (len <= 0 || len > 10_000_000) throw new InvalidDataException("Invalid frame length.");
        var data = await ReadExactAsync(ns, len, ct);
        return Encoding.UTF8.GetString(data);
    }

    private static async Task<byte[]> ReadExactAsync(NetworkStream ns, int n, CancellationToken ct)
    {
        byte[] buffer = new byte[n];
        int read = 0;
        while (read < n)
        {
            int r = await ns.ReadAsync(buffer, read, n - read, ct);
            if (r == 0) throw new EndOfStreamException();
            read += r;
        }
        return buffer;
    }
}

public static class CertUtil
{
    public static bool VerifyCertWithCa(CertificateSigned cert, string caSpkiB64)
    {
        var now = DateTimeOffset.UtcNow;
        var nb = DateTimeOffset.Parse(cert.ValidNotBeforeUtc);
        var na = DateTimeOffset.Parse(cert.ValidNotAfterUtc);
        if (!(now >= nb && now <= na)) return false;

        var unsignedPart = new CertificateUnsigned
        {
            SubjectId = cert.SubjectId,
            SubjectPublicKeyAlgorithm = cert.SubjectPublicKeyAlgorithm,
            SubjectPublicKeySpkiBase64 = cert.SubjectPublicKeySpkiBase64,
            ValidNotBeforeUtc = cert.ValidNotBeforeUtc,
            ValidNotAfterUtc = cert.ValidNotAfterUtc,
            SerialNumber = cert.SerialNumber
        };

        var unsignedJson = JsonSerializer.Serialize(unsignedPart, JsonOpt.Strict);
        var data = Encoding.UTF8.GetBytes(unsignedJson);
        var sig = Convert.FromBase64String(cert.CaSignatureBase64);

        using var caRsa = RSA.Create();
        caRsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(caSpkiB64), out _);
        return caRsa.VerifyData(data, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
    }

    public static RSA ExtractSubjectRsa(CertificateSigned cert)
    {
        var spki = Convert.FromBase64String(cert.SubjectPublicKeySpkiBase64);
        var rsa = RSA.Create();
        rsa.ImportSubjectPublicKeyInfo(spki, out _);
        return rsa;
    }
}

public static class RsaUtil
{
    public static byte[] EncryptOaep(RSA rsaPub, byte[] plaintext) =>
        rsaPub.Encrypt(plaintext, RSAEncryptionPadding.OaepSHA256);

    public static byte[] DecryptOaep(RSA rsaPriv, byte[] ciphertext) =>
        rsaPriv.Decrypt(ciphertext, RSAEncryptionPadding.OaepSHA256);
}

public static class SymUtil
{
    public static byte[] F(byte[] x)
    {
        using var sha = SHA256.Create();
        var h = sha.ComputeHash(x);
        byte[] out16 = new byte[16];
        Array.Copy(h, 0, out16, 0, 16);
        return out16;
    }

    public static GcmBlob EncryptGcm(byte[] key32, byte[] plaintext, byte[]? aad = null)
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] cipher = new byte[plaintext.Length];
        byte[] tag = new byte[16];

        using var gcm = new AesGcm(key32, 16);
        gcm.Encrypt(nonce, plaintext, cipher, tag, aad);

        return new GcmBlob
        {
            NonceB64 = Convert.ToBase64String(nonce),
            CipherB64 = Convert.ToBase64String(cipher),
            TagB64 = Convert.ToBase64String(tag)
        };
    }

    public static byte[] DecryptGcm(byte[] key32, byte[] nonce, byte[] cipher, byte[] tag, byte[]? aad = null)
    {
        byte[] plaintext = new byte[cipher.Length];
        using var gcm = new AesGcm(key32, 16);
        gcm.Decrypt(nonce, cipher, tag, plaintext, aad);
        return plaintext;
    }
}

public static class ProtoCodec
{
    // Step2(1): [N1(16) || IDA(utf8)]
    public static (byte[] N1, string IDA) Decode_N1_ID(byte[] p)
    {
        if (p.Length < 16) throw new InvalidDataException("p too short");
        byte[] n1 = new byte[16];
        Array.Copy(p, 0, n1, 0, 16);
        var ida = Encoding.UTF8.GetString(p, 16, p.Length - 16);
        return (n1, ida);
    }

    public static byte[] Encode_N1_N2(byte[] n1, byte[] n2)
    {
        if (n1.Length != 16 || n2.Length != 16) throw new ArgumentException("Nonces must be 16 bytes");
        byte[] p = new byte[32];
        Array.Copy(n1, 0, p, 0, 16);
        Array.Copy(n2, 0, p, 16, 16);
        return p;
    }

    // Step2(4) plaintext: [KmLen(2) || Km || SigLen(2) || Sig]
    public static (byte[] Km, byte[] Sig) Decode_Km_Sig(byte[] p)
    {
        if (p.Length < 4) throw new InvalidDataException("bad km/sig blob");
        int kmLen = (p[0] << 8) | p[1];
        if (kmLen <= 0 || p.Length < 2 + kmLen + 2) throw new InvalidDataException("bad kmLen");
        byte[] km = new byte[kmLen];
        Array.Copy(p, 2, km, 0, kmLen);

        int sigLenPos = 2 + kmLen;
        int sigLen = (p[sigLenPos] << 8) | p[sigLenPos + 1];
        int sigPos = sigLenPos + 2;
        if (sigLen <= 0 || p.Length < sigPos + sigLen) throw new InvalidDataException("bad sigLen");

        byte[] sig = new byte[sigLen];
        Array.Copy(p, sigPos, sig, 0, sigLen);
        return (km, sig);
    }

    // Step3(2) plaintext: [KsLen(2)||Ks|| IDA_len(2)||IDA || IDB_len(2)||IDB || fN1(16) || N2s(16)]
    public static byte[] Encode_S3_Payload(byte[] ks, string ida, string idb, byte[] fn1_16, byte[] n2s_16)
    {
        if (fn1_16.Length != 16 || n2s_16.Length != 16) throw new ArgumentException("f(N1) and N2 must be 16 bytes");
        var idaB = Encoding.UTF8.GetBytes(ida);
        var idbB = Encoding.UTF8.GetBytes(idb);

        using var ms = new MemoryStream();
        WriteU16(ms, (ushort)ks.Length);
        ms.Write(ks);
        WriteU16(ms, (ushort)idaB.Length);
        ms.Write(idaB);
        WriteU16(ms, (ushort)idbB.Length);
        ms.Write(idbB);
        ms.Write(fn1_16);
        ms.Write(n2s_16);
        return ms.ToArray();
    }

    private static void WriteU16(Stream s, ushort v)
    {
        s.WriteByte((byte)(v >> 8));
        s.WriteByte((byte)(v & 0xFF));
    }
}
