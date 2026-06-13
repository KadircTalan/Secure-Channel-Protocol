// Client1App - Initiator (A) - .NET 8 WinForms (single-file UI, no designer)
// - CA'dan sertifika ister (Adım 1)
// - Client2'ye bağlanır, sertifika değişimi yapar, Step 2 (Km) ve Step 3 (Ks) handshake uygular
// - Handshake sonrası bağlantıyı açık tutar, Ks ile AES-GCM şifreli mesajlaşır

using System;
using System.Buffers.Binary;
using System.IO;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Client1App;

internal static class Program
{
    [STAThread]
    static void Main()
    {
        ApplicationConfiguration.Initialize();
        Application.Run(new Client1Form());
    }
}

public sealed class Client1Form : Form
{
    // =========================================================
    // UI KONTROLLERİ
    // =========================================================

    // CA bilgileri
    private readonly TextBox _txtCaIp = new() { Width = 170, Text = "" };
    private readonly TextBox _txtCaPort = new() { Width = 80, Text = "5050" };
    private readonly TextBox _txtSubjectId = new() { Width = 160, Text = "Client1" };

    // Sertifika/anahtar butonları
    private readonly Button _btnGenKeys = new()
    {
        Text = "Generate Client Keys",
        AutoSize = true,
        AutoSizeMode = AutoSizeMode.GrowAndShrink
    };

    private readonly Button _btnLoadKeys = new()
    {
        Text = "Load Client Keys",
        AutoSize = true,
        AutoSizeMode = AutoSizeMode.GrowAndShrink
    };

    private readonly Button _btnReqCert = new()
    {
        Text = "Request Certificate",
        AutoSize = true,
        AutoSizeMode = AutoSizeMode.GrowAndShrink
    };

    private readonly Button _btnVerifyCert = new()
    {
        Text = "Verify Certificate",
        AutoSize = true,
        AutoSizeMode = AutoSizeMode.GrowAndShrink
    };

    // Peer (Client2) bilgileri
    private readonly TextBox _txtPeerIp = new() { Width = 170, Text = "" };
    private readonly TextBox _txtPeerPort = new() { Width = 90, Text = "6060" };
    private readonly Button _btnStartHandshake = new()
    {
        Text = "Start Handshake",
        AutoSize = true,
        AutoSizeMode = AutoSizeMode.GrowAndShrink
    };

    // Mesajlaşma
    private readonly TextBox _txtMsg = new() { Width = 260, Text = "Selam Client2" };
    private readonly Button _btnSendMsg = new()
    {
        Text = "Send Msg",
        AutoSize = true,
        AutoSizeMode = AutoSizeMode.GrowAndShrink
    };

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
    private string? _caPubSpkiB64;

    private RSA? _peerRsaPub;
    private string? _peerId;

    private byte[]? _km;
    private byte[]? _ks;

    private TcpClient? _activeTcp;
    private NetworkStream? _activeStream;

    private long _rxCtr = -1;
    private long _txCtr = 0;

    // =========================================================
    // DOSYALAR
    // =========================================================

    private const string ClientPrivateKeyFile = "client1_private_pkcs8.b64";
    private const string ClientPublicKeyFile = "client1_public_spki.b64";
    private const string ClientCertFile = "client1_cert.json";
    private const string CaPubFile = "ca_public_spki_from_ca.b64";

    // ================================
    // 2) CONSTRUCTOR 
    // ================================
    public Client1Form()
    {
        Text = "Client1 (Initiator) - BIM437";
        Width = 1180;
        Height = 760;

        // FORM AŞIRI KÜÇÜLÜRSE UI DAĞILMASIN (CAApp gibi “mantıklı” küçülme)
        MinimumSize = new System.Drawing.Size(980, 520);

        // DPI/font farklarında daha stabil yerleşim
        AutoScaleMode = AutoScaleMode.Dpi;

        // Placeholder (Text boşken soluk rehber metin)
        _txtCaIp.PlaceholderText = "CA IPv4 girin";
        _txtPeerIp.PlaceholderText = "Client2 IPv4 girin";
        // İlk açılışta ölçüm sapmasını kesmek için
        SuspendLayout();


        // =========================
        // ÜST ALAN: 2 SATIR + AUTOSIZE
        // (Daralınca taşarsa alt satıra SARAR, ama log alanı ezilmez)
        // =========================
        var top = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(10),
            ColumnCount = 1,
            RowCount = 2
        };
        top.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        var row1 = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            WrapContents = true,                  // ÖNEMLİ: Daralınca alt satıra geçsin
            FlowDirection = FlowDirection.LeftToRight,
            Margin = new Padding(0),
            Padding = new Padding(0)
        };

        var row2 = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            WrapContents = true,                  // ÖNEMLİ: Daralınca alt satıra geçsin
            FlowDirection = FlowDirection.LeftToRight,
            Margin = new Padding(0),
            Padding = new Padding(0)
        };
        top.SuspendLayout();
        row1.SuspendLayout();
        row2.SuspendLayout();


        // Boşluk/çarpılma olmasın diye kontrollü margin
        ApplyTightMargin(
            _txtCaIp, _txtCaPort, _txtSubjectId,
            _btnGenKeys, _btnLoadKeys, _btnReqCert, _btnVerifyCert,
            _txtPeerIp, _txtPeerPort, _btnStartHandshake,
            _txtMsg, _btnSendMsg
        );

        // --- Row1: CA + cert işleri ---
        row1.Controls.Add(MakeLabel("CA IP:"));
        row1.Controls.Add(_txtCaIp);

        row1.Controls.Add(MakeLabel("Port:"));
        row1.Controls.Add(_txtCaPort);

        row1.Controls.Add(MakeLabel("Subject ID:"));
        row1.Controls.Add(_txtSubjectId);

        row1.Controls.Add(_btnGenKeys);
        row1.Controls.Add(_btnLoadKeys);
        row1.Controls.Add(_btnReqCert);
        row1.Controls.Add(_btnVerifyCert);

        // --- Row2: Peer + handshake + message ---
        row2.Controls.Add(MakeLabel("Peer IP:"));
        row2.Controls.Add(_txtPeerIp);

        row2.Controls.Add(MakeLabel("Peer Port:"));
        row2.Controls.Add(_txtPeerPort);

        row2.Controls.Add(_btnStartHandshake);

        row2.Controls.Add(MakeLabel("Message:"));
        row2.Controls.Add(_txtMsg);

        row2.Controls.Add(_btnSendMsg);

        top.Controls.Add(row1, 0, 0);
        top.Controls.Add(row2, 0, 1);

        Controls.Add(_log);
        Controls.Add(top);

        row2.ResumeLayout(false);
        row1.ResumeLayout(false);
        top.ResumeLayout(false);
        ResumeLayout(false);

        // “İLK AÇILIŞTA KAYIK, TIKLAYINCA DÜZELİYOR” BUG’INI BASTIR
        Shown += (_, __) =>
        {
            BeginInvoke(new Action(() =>
            {
                // İlk paint/handle sonrası AutoSize ölçümünü yeniden yaptır (tıklayınca düzelme ile aynı etki)
                top.SuspendLayout();
                row1.SuspendLayout();
                row2.SuspendLayout();

                // AutoSize ölçüm bug'ını en temiz tetikleyen yöntem: AutoSize toggle
                top.AutoSize = false;  row1.AutoSize = false;  row2.AutoSize = false;
                top.AutoSize = true;   row1.AutoSize = true;   row2.AutoSize = true;

                row2.ResumeLayout(true);
                row1.ResumeLayout(true);
                top.ResumeLayout(true);

                top.PerformLayout();
                top.Refresh();
            }));
        };

        // =========================
        // EVENTLER
        // =========================
        _btnGenKeys.Click += (_, __) => GenerateKeys();
        _btnLoadKeys.Click += (_, __) => LoadKeys();
        _btnReqCert.Click += async (_, __) => await RequestCertificateAsync();
        _btnVerifyCert.Click += (_, __) => VerifyMyCertificate();
        _btnStartHandshake.Click += async (_, __) => await StartHandshakeAsync();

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

                await SendMsgAsync(_activeStream, "Client1", _txtMsg.Text, _ks);
            }
            catch (Exception ex)
            {
                Log("SendMsg HATA: " + ex.Message);
            }
        };

        FormClosing += (_, __) =>
        {
            try { _activeStream?.Close(); } catch { }
            try { _activeTcp?.Close(); } catch { }
        };

        Log("Client1 hazır. (1) CA'dan sertifika al. (2) Client2'ye Start Handshake.");
        Log("Tek PC test: Peer IP = 127.0.0.1, Peer Port = 6060");
    }

    // ================================
    // 3) HELPER’LAR 
    // ================================
    private static Label MakeLabel(string text) =>
        new()
        {
            Text = text,
            AutoSize = true,
            // TextBox hizasına gelsin
            Padding = new Padding(0, 7, 6, 0),
            Margin = new Padding(6, 2, 6, 2)
        };

    private static void ApplyTightMargin(params Control[] controls)
    {
        foreach (var c in controls)
        {
            // “Boşluklar patladı” olayını keser
            c.Margin = new Padding(4, 2, 4, 2);
            c.Anchor = AnchorStyles.Left;
        }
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

            Log($"Client1 RSA-3072 keys oluşturuldu:\n- {ClientPrivateKeyFile}\n- {ClientPublicKeyFile}");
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

            Log("Client1 private key yüklendi.");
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
    // HANDSHAKE + MESAJLAŞMA
    // =========================================================
    private async Task StartHandshakeAsync()
    {
        if (_clientRsa is null) { Log("HATA: Önce Load/Generate client keys."); return; }

        if (_myCert is null && File.Exists(ClientCertFile))
            _myCert = JsonSerializer.Deserialize<CertificateSigned>(File.ReadAllText(ClientCertFile), JsonOpt.Strict);

        if (string.IsNullOrWhiteSpace(_caPubSpkiB64) && File.Exists(CaPubFile))
            _caPubSpkiB64 = File.ReadAllText(CaPubFile).Trim();

        if (_myCert is null) { Log("HATA: Önce CA'dan sertifika al."); return; }
        if (string.IsNullOrWhiteSpace(_caPubSpkiB64)) { Log("HATA: CA public key eksik."); return; }

        if (!int.TryParse(_txtPeerPort.Text.Trim(), out int port)) { Log("HATA: Peer port geçersiz."); return; }

        var peerIp = _txtPeerIp.Text.Trim();
        if (string.IsNullOrWhiteSpace(peerIp)) { Log("HATA: Peer IP boş olamaz."); return; }

        try
        {
            try { _activeStream?.Close(); } catch { }
            try { _activeTcp?.Close(); } catch { }

            _activeTcp = new TcpClient();
            Log($"Client2'ye bağlanılıyor: {peerIp}:{port} ...");
            await _activeTcp.ConnectAsync(peerIp, port);
            _activeStream = _activeTcp.GetStream();
            var ns = _activeStream;

            // 0) CERT EXCHANGE
            var certEx = new Envelope<CertExchange>
            {
                Type = "CERT_EX",
                Payload = new CertExchange { Certificate = _myCert }
            };
            await NetFraming.WriteFrameAsync(ns, JsonSerializer.Serialize(certEx, JsonOpt.Strict), CancellationToken.None);

            var exResJson = await NetFraming.ReadFrameAsStringAsync(ns, CancellationToken.None);
            var exRes = JsonSerializer.Deserialize<Envelope<CertExchange>>(exResJson, JsonOpt.Strict);
            if (exRes?.Payload?.Certificate is null || exRes.Type != "CERT_EX_RES")
                throw new InvalidDataException("Expected CERT_EX_RES");

            var client2Cert = exRes.Payload.Certificate;

            // !!! PEER SERTİFİKASI CA İLE DOĞRULANMAZSA HANDSHAKE BİTMELİ !!!
            if (!CertUtil.VerifyCertWithCa(client2Cert, _caPubSpkiB64))
                throw new CryptographicException("Client2 cert failed CA verification.");

            _peerId = client2Cert.SubjectId;
            _peerRsaPub?.Dispose();
            _peerRsaPub = CertUtil.ExtractSubjectRsa(client2Cert);

            Log($"CERT_EX OK. Peer={_peerId}");

            // ---- STEP 2 ----
            var n1 = RandomNumberGenerator.GetBytes(16);
            var p21 = ProtoCodec.Encode_N1_ID(n1, _myCert.SubjectId);
            var enc21 = RsaUtil.EncryptOaep(_peerRsaPub!, p21);

            await NetFraming.WriteFrameAsync(ns, JsonSerializer.Serialize(new Envelope<RsaBlob>
            {
                Type = "M2_1",
                Payload = new RsaBlob { B64 = Convert.ToBase64String(enc21) }
            }, JsonOpt.Strict), CancellationToken.None);

            var m22Json = await NetFraming.ReadFrameAsStringAsync(ns, CancellationToken.None);
            var m22 = JsonSerializer.Deserialize<Envelope<RsaBlob>>(m22Json, JsonOpt.Strict);
            if (m22?.Payload is null || m22.Type != "M2_2") throw new InvalidDataException("Expected M2_2");

            var p22 = RsaUtil.DecryptOaep(_clientRsa!, Convert.FromBase64String(m22.Payload.B64));
            var (n1Back, n2) = ProtoCodec.Decode_N1_N2(p22);

            if (!CryptographicOperations.FixedTimeEquals(n1Back, n1))
                throw new CryptographicException("N1 mismatch in Step2(2).");
            Log("Step2(2) N1 OK. Got N2.");

            var enc23 = RsaUtil.EncryptOaep(_peerRsaPub!, n2);
            await NetFraming.WriteFrameAsync(ns, JsonSerializer.Serialize(new Envelope<RsaBlob>
            {
                Type = "M2_3",
                Payload = new RsaBlob { B64 = Convert.ToBase64String(enc23) }
            }, JsonOpt.Strict), CancellationToken.None);

            // (4) Km + signature (hybrid)
            _km = RandomNumberGenerator.GetBytes(32);

            // !!! Km'yi İMZALAMAK: “BU Km'yi BEN ÜRETTİM” KANITIDIR !!!
            var sigA = _clientRsa!.SignData(_km, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            var p24 = ProtoCodec.Encode_Km_Sig(_km, sigA);

            var ktmp = RandomNumberGenerator.GetBytes(32);
            var gcm = SymUtil.EncryptGcm(ktmp, p24, aad: null);
            var rsaKtmp = RsaUtil.EncryptOaep(_peerRsaPub!, ktmp);

            await NetFraming.WriteFrameAsync(ns, JsonSerializer.Serialize(new Envelope<HybridBlob>
            {
                Type = "M2_4",
                Payload = new HybridBlob
                {
                    RsaKeyEncB64 = Convert.ToBase64String(rsaKtmp),
                    NonceB64 = gcm.NonceB64,
                    CipherB64 = gcm.CipherB64,
                    TagB64 = gcm.TagB64
                }
            }, JsonOpt.Strict), CancellationToken.None);

            Log($"Master key Km gönderildi ✅  Km(Base64)={Convert.ToBase64String(_km)}");

            // ---- STEP 3 ----
            var n1s = RandomNumberGenerator.GetBytes(16);
            await NetFraming.WriteFrameAsync(ns, JsonSerializer.Serialize(new Envelope<PlainIdNonce>
            {
                Type = "S3_1",
                Payload = new PlainIdNonce { Id = _myCert.SubjectId, NonceB64 = Convert.ToBase64String(n1s) }
            }, JsonOpt.Strict), CancellationToken.None);

            var s32Json = await NetFraming.ReadFrameAsStringAsync(ns, CancellationToken.None);
            var s32 = JsonSerializer.Deserialize<Envelope<GcmBlob>>(s32Json, JsonOpt.Strict);
            if (s32?.Payload is null || s32.Type != "S3_2") throw new InvalidDataException("Expected S3_2");

            var pt32 = SymUtil.DecryptGcm(_km!,
                Convert.FromBase64String(s32.Payload.NonceB64),
                Convert.FromBase64String(s32.Payload.CipherB64),
                Convert.FromBase64String(s32.Payload.TagB64),
                aad: null);

            var (ks, ida, idb, fn1, n2s) = ProtoCodec.Decode_S3_Payload(pt32);

            if (ida != _myCert.SubjectId || idb != _peerId)
                throw new CryptographicException("ID mismatch in Step3(2).");

            var fn1Expected = SymUtil.F(n1s);
            if (!CryptographicOperations.FixedTimeEquals(fn1, fn1Expected))
                throw new CryptographicException("f(N1) mismatch in Step3(2).");

            _ks = ks;
            Log($"Session key Ks alındı ✅  Ks(Base64)={Convert.ToBase64String(_ks)}");

            var fn2 = SymUtil.F(n2s);
            var enc33 = SymUtil.EncryptGcm(_ks!, fn2, aad: null);

            await NetFraming.WriteFrameAsync(ns, JsonSerializer.Serialize(new Envelope<GcmBlob>
            {
                Type = "S3_3",
                Payload = enc33
            }, JsonOpt.Strict), CancellationToken.None);

            Log("Handshake COMPLETE ✅");
            Log("Artık Ks ile MSG frame’leri gönderilebilir.");

            _rxCtr = -1;
            _txCtr = 0;

            _ = Task.Run(() => MsgLoopAsync(ns));
        }
        catch (Exception ex)
        {
            Log("HANDSHAKE HATA: " + ex.Message);
        }
    }

    private async Task MsgLoopAsync(NetworkStream ns)
    {
        while (true)
        {
            string json;
            try { json = await NetFraming.ReadFrameAsStringAsync(ns, CancellationToken.None); }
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

                var aad = Encoding.UTF8.GetBytes($"{m.From}|{m.Ctr}");
                var pt = SymUtil.DecryptGcm(_ks, nonce, cipher, tag, aad);

                _rxCtr = m.Ctr;
                Log($"MSG from {m.From} ctr={m.Ctr} => {Encoding.UTF8.GetString(pt)}");

                var ack = new Envelope<MsgAck>
                {
                    Type = "MSG_ACK",
                    Payload = new MsgAck { Ctr = m.Ctr, Info = "OK" }
                };
                await NetFraming.WriteFrameAsync(ns, JsonSerializer.Serialize(ack, JsonOpt.Strict), CancellationToken.None);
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

// =========================================================
// MODELLER / UTILS 
// =========================================================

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
    public string RsaKeyEncB64 { get; set; } = "";
    public string NonceB64 { get; set; } = "";
    public string CipherB64 { get; set; } = "";
    public string TagB64 { get; set; } = "";
}

public sealed class PlainIdNonce { public string Id { get; set; } = ""; public string NonceB64 { get; set; } = ""; }

public sealed class GcmBlob { public string NonceB64 { get; set; } = ""; public string CipherB64 { get; set; } = ""; public string TagB64 { get; set; } = ""; }

public sealed class MsgEnc
{
    public long Ctr { get; set; }
    public string From { get; set; } = "";
    public string NonceB64 { get; set; } = "";
    public string CipherB64 { get; set; } = "";
    public string TagB64 { get; set; } = "";
}

public sealed class MsgAck { public long Ctr { get; set; } public string Info { get; set; } = "OK"; }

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
    public string SubjectPublicKeyAlgorithm { get; set; } = "";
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
    public static byte[] Encode_N1_ID(byte[] n1, string ida)
    {
        if (n1.Length != 16) throw new ArgumentException("N1 must be 16 bytes");
        var idb = Encoding.UTF8.GetBytes(ida);
        byte[] p = new byte[16 + idb.Length];
        Array.Copy(n1, 0, p, 0, 16);
        Array.Copy(idb, 0, p, 16, idb.Length);
        return p;
    }

    public static (byte[] N1, byte[] N2) Decode_N1_N2(byte[] p)
    {
        if (p.Length != 32) throw new InvalidDataException("Expected 32 bytes");
        byte[] n1 = new byte[16];
        byte[] n2 = new byte[16];
        Array.Copy(p, 0, n1, 0, 16);
        Array.Copy(p, 16, n2, 0, 16);
        return (n1, n2);
    }

    public static byte[] Encode_Km_Sig(byte[] km, byte[] sig)
    {
        if (km.Length > 65535 || sig.Length > 65535) throw new ArgumentException("Too long");
        using var ms = new MemoryStream();
        WriteU16(ms, (ushort)km.Length);
        ms.Write(km);
        WriteU16(ms, (ushort)sig.Length);
        ms.Write(sig);
        return ms.ToArray();
    }

    public static (byte[] Ks, string IDA, string IDB, byte[] fN1, byte[] N2s) Decode_S3_Payload(byte[] p)
    {
        int pos = 0;
        ushort ksLen = ReadU16(p, ref pos);
        var ks = Slice(p, ref pos, ksLen);

        ushort idaLen = ReadU16(p, ref pos);
        var ida = Encoding.UTF8.GetString(Slice(p, ref pos, idaLen));

        ushort idbLen = ReadU16(p, ref pos);
        var idb = Encoding.UTF8.GetString(Slice(p, ref pos, idbLen));

        var fn1 = Slice(p, ref pos, 16);
        var n2s = Slice(p, ref pos, 16);

        return (ks, ida, idb, fn1, n2s);

        static byte[] Slice(byte[] b, ref int pos, int n)
        {
            if (pos + n > b.Length) throw new InvalidDataException("Truncated");
            byte[] outB = new byte[n];
            Array.Copy(b, pos, outB, 0, n);
            pos += n;
            return outB;
        }
    }

    private static void WriteU16(Stream s, ushort v)
    {
        s.WriteByte((byte)(v >> 8));
        s.WriteByte((byte)(v & 0xFF));
    }

    private static ushort ReadU16(byte[] b, ref int pos)
    {
        if (pos + 2 > b.Length) throw new InvalidDataException("Truncated u16");
        ushort v = (ushort)((b[pos] << 8) | b[pos + 1]);
        pos += 2;
        return v;
    }
}
