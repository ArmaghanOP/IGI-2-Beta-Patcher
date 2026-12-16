// Copyright (c) 2026 Armaghan OP Org.
// Author: Armaghan OP Org. | License: MIT
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Forms;

[assembly: AssemblyTitle("IGI 2 Beta Patcher")]
[assembly: AssemblyDescription("Windows 10/11 DirectX Patcher for Project IGI 2 (2002 Beta)")]
[assembly: AssemblyCompany("Armaghan OP Org.")]
[assembly: AssemblyProduct("Project IGI 2 Beta Patcher")]
[assembly: AssemblyCopyright("© 2026 Armaghan OP Org.")]
[assembly: AssemblyVersion("1.2.0.0")]
[assembly: AssemblyFileVersion("1.2.0.0")]

namespace IGI2BetaPatcher {
    internal sealed class PatchChunk {
        public uint Offset;
        public byte[] Expected;
        public byte[] Patched;
    }

    internal sealed class PatchManifest {
        public uint InputSize;
        public byte[] InputSha256;
        public byte[] OutputSha256;
        public List<PatchChunk> Chunks = new List<PatchChunk>();

        public static PatchManifest LoadEmbedded() {
            var asm = Assembly.GetExecutingAssembly();
            using (var stream = asm.GetManifestResourceStream("patch_manifest.bin")) {
                if (stream == null)
                    throw new InvalidOperationException("Missing embedded patch_manifest.bin resource.");
                using (var br = new BinaryReader(stream)) {
                    byte[] magic = br.ReadBytes(4);
                    if (magic.Length != 4 || Encoding.ASCII.GetString(magic) != "IG2P")
                        throw new InvalidDataException("Invalid patch manifest header.");
                    var m = new PatchManifest {
                        InputSize = br.ReadUInt32(),
                        InputSha256 = br.ReadBytes(32),
                        OutputSha256 = br.ReadBytes(32)
                    };
                    uint count = br.ReadUInt32();
                    for (uint i = 0; i < count; i++) {
                        uint off = br.ReadUInt32();
                        int len = br.ReadInt32();
                        byte[] exp = br.ReadBytes(len);
                        byte[] pat = br.ReadBytes(len);
                        m.Chunks.Add(new PatchChunk { Offset = off, Expected = exp, Patched = pat });
                    }
                    return m;
                }
            }
        }
    }

    internal sealed class StockDelta {
        public uint StockSize;
        public byte[] StockSha256;
        public uint OutputSize;
        public byte[] OutputSha256;
        public byte[] CompressedXor;

        public static StockDelta TryLoadEmbedded() {
            var asm = Assembly.GetExecutingAssembly();
            using (var stream = asm.GetManifestResourceStream("stock_delta.bin")) {
                if (stream == null) return null;
                using (var br = new BinaryReader(stream)) {
                    byte[] magic = br.ReadBytes(4);
                    if (magic.Length != 4 || Encoding.ASCII.GetString(magic) != "IG2X")
                        throw new InvalidDataException("Invalid stock delta header.");
                    var d = new StockDelta {
                        StockSize = br.ReadUInt32(),
                        StockSha256 = br.ReadBytes(32),
                        OutputSize = br.ReadUInt32(),
                        OutputSha256 = br.ReadBytes(32)
                    };
                    int rem = (int)(stream.Length - stream.Position);
                    d.CompressedXor = br.ReadBytes(rem);
                    return d;
                }
            }
        }

        public byte[] Apply(byte[] stockBytes) {
            byte[] outBuf = new byte[OutputSize];
            using (var ms = new MemoryStream(CompressedXor))
            using (var gz = new GZipStream(ms, CompressionMode.Decompress)) {
                int total = 0;
                while (total < outBuf.Length) {
                    int n = gz.Read(outBuf, total, outBuf.Length - total);
                    if (n == 0) break;
                    total += n;
                }
                if (total != outBuf.Length)
                    throw new InvalidDataException("Truncated stock delta data.");
            }
            for (int i = 0; i < outBuf.Length; i++) {
                outBuf[i] ^= stockBytes[i];
            }
            return outBuf;
        }
    }

    public sealed class PatcherForm : Form {
        private const int SafeDiscBetaSize = 4733732;
        private const string SafeDiscBetaSha256 = "976D77846642E2FC89C48F23577834F5A98AD49BA212FC65089D39725C5ACED8";
        private const int WorldFovFileOffset = 0x2A5F50;
        private const int WeaponFovFileOffset = 0x2A6448;

        private readonly PatchManifest _manifest;
        private readonly StockDelta _stockDelta;

        private TextBox _txtPath;
        private Label _lblStatus;
        private Label _lblHash;
        private CheckBox _chkBackup;
        private CheckBox _chkDgVoodoo;
        private TextBox _txtLog;
        private Button _btnPatch;
        private Button _btnRestore;

        public PatcherForm() {
            _manifest = PatchManifest.LoadEmbedded();
            _stockDelta = StockDelta.TryLoadEmbedded();

            Text = "IGI 2 Beta Patcher";
            Font = new Font("Segoe UI", 9f);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(516, 368);
            AutoScaleMode = AutoScaleMode.Font;

            InitControls();

            string localExe = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "igi2.exe");
            if (File.Exists(localExe)) {
                _txtPath.Text = localExe;
            }
            InspectTarget();
        }

        private void InitControls() {
            var grpTarget = new GroupBox {
                Text = "Game Executable",
                Location = new Point(12, 10),
                Size = new Size(492, 98)
            };

            _txtPath = new TextBox {
                Location = new Point(12, 22),
                Size = new Size(384, 23)
            };
            _txtPath.TextChanged += (s, e) => InspectTarget();

            var btnBrowse = new Button {
                Text = "Browse...",
                Location = new Point(402, 21),
                Size = new Size(78, 25)
            };
            btnBrowse.Click += (s, e) => BrowseExe();

            _lblStatus = new Label {
                Location = new Point(12, 52),
                Size = new Size(468, 18),
                Font = new Font("Segoe UI", 9f, FontStyle.Bold)
            };

            _lblHash = new Label {
                Location = new Point(12, 72),
                Size = new Size(468, 18),
                ForeColor = SystemColors.GrayText,
                AutoEllipsis = true
            };

            grpTarget.Controls.Add(_txtPath);
            grpTarget.Controls.Add(btnBrowse);
            grpTarget.Controls.Add(_lblStatus);
            grpTarget.Controls.Add(_lblHash);

            var grpOptions = new GroupBox {
                Text = "Options",
                Location = new Point(12, 114),
                Size = new Size(492, 72)
            };

            _chkBackup = new CheckBox {
                Text = "Backup original igi2.exe to igi2.exe.bak",
                Checked = true,
                AutoSize = true,
                Location = new Point(12, 22)
            };

            _chkDgVoodoo = new CheckBox {
                Text = "Write dgVoodoo.conf into game folder (D3D8 -> D3D11)",
                Checked = true,
                AutoSize = true,
                Location = new Point(12, 44)
            };

            grpOptions.Controls.Add(_chkBackup);
            grpOptions.Controls.Add(_chkDgVoodoo);

            _txtLog = new TextBox {
                Location = new Point(12, 194),
                Size = new Size(492, 96),
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                BackColor = SystemColors.Window,
                Font = new Font("Consolas", 8.5f)
            };

            var lnkDgVoodoo = new LinkLabel {
                Text = "Download dgVoodoo 2",
                AutoSize = true,
                Location = new Point(12, 326)
            };
            lnkDgVoodoo.LinkClicked += (s, e) => {
                Process.Start(new ProcessStartInfo("https://dege.freeweb.hu/dgVoodoo2/dgVoodoo2/") { UseShellExecute = true });
            };

            var btnFov = new Button {
                Text = "FOV Settings...",
                Location = new Point(142, 294),
                Size = new Size(92, 27)
            };
            btnFov.Click += (s, e) => {
                using (var form = new FovSettingsForm(_txtPath.Text.Trim())) form.ShowDialog(this);
            };

            var lblCredit = new Label {
                Text = "© 2026 Armaghan OP Org.",
                AutoSize = true,
                ForeColor = SystemColors.GrayText,
                Location = new Point(12, 344)
            };

            _btnRestore = new Button {
                Text = "Restore .bak",
                Location = new Point(242, 328),
                Size = new Size(92, 27),
                Enabled = false
            };
            _btnRestore.Click += (s, e) => RestoreBackup();

            _btnPatch = new Button {
                Text = "Patch",
                Location = new Point(340, 328),
                Size = new Size(80, 27),
                Enabled = false
            };
            _btnPatch.Click += (s, e) => ApplyPatch();

            var btnClose = new Button {
                Text = "Close",
                Location = new Point(426, 328),
                Size = new Size(78, 27)
            };
            btnClose.Click += (s, e) => Close();

            Controls.Add(grpTarget);
            Controls.Add(grpOptions);
            Controls.Add(_txtLog);
            Controls.Add(lnkDgVoodoo);
            Controls.Add(btnFov);
            Controls.Add(lblCredit);
            Controls.Add(_btnRestore);
            Controls.Add(_btnPatch);
            Controls.Add(btnClose);

            AcceptButton = _btnPatch;
            CancelButton = btnClose;

            Log("Select your Project IGI 2 (2002 Beta) igi2.exe to begin.");
        }

        private void Log(string msg) {
            _txtLog.AppendText(msg + Environment.NewLine);
        }

        private void BrowseExe() {
            using (var dlg = new OpenFileDialog {
                Title = "Select igi2.exe",
                Filter = "igi2.exe|igi2.exe|Executable files (*.exe)|*.exe"
            }) {
                if (!string.IsNullOrWhiteSpace(_txtPath.Text)) {
                    try {
                        string dir = Path.GetDirectoryName(_txtPath.Text);
                        if (Directory.Exists(dir)) dlg.InitialDirectory = dir;
                    } catch { }
                }
                if (dlg.ShowDialog(this) == DialogResult.OK) {
                    _txtPath.Text = dlg.FileName;
                }
            }
        }

        private static string HexOf(byte[] bytes) {
            var sb = new StringBuilder(bytes.Length * 2);
            foreach (byte b in bytes) sb.Append(b.ToString("X2"));
            return sb.ToString();
        }

        private static byte[] Sha256Of(byte[] data) {
            using (var sha = SHA256.Create()) return sha.ComputeHash(data);
        }

        private static bool BytesEqual(byte[] a, byte[] b) {
            if (a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false;
            return true;
        }

        private static bool MatchesWithDefaultFov(byte[] data, byte[] expectedSha) {
            if (data.Length != 3188224 || WorldFovFileOffset + 8 > data.Length || WeaponFovFileOffset + 8 > data.Length)
                return false;
            byte[] normalized = (byte[])data.Clone();
            Buffer.BlockCopy(BitConverter.GetBytes(90.0 * (Math.PI / 360.0)), 0, normalized, WorldFovFileOffset, 8);
            Buffer.BlockCopy(BitConverter.GetBytes(60.0 * (Math.PI / 360.0)), 0, normalized, WeaponFovFileOffset, 8);
            return BytesEqual(Sha256Of(normalized), expectedSha);
        }

        private void InspectTarget() {
            string path = (_txtPath.Text ?? string.Empty).Trim();
            string bakPath = string.IsNullOrEmpty(path) ? string.Empty : path + ".bak";
            _btnRestore.Enabled = !string.IsNullOrEmpty(bakPath) && File.Exists(bakPath);

            if (string.IsNullOrEmpty(path) || !File.Exists(path)) {
                _lblStatus.Text = "No file selected.";
                _lblStatus.ForeColor = SystemColors.GrayText;
                _lblHash.Text = "";
                _btnPatch.Enabled = false;
                return;
            }

            try {
                byte[] data = File.ReadAllBytes(path);
                byte[] sha = Sha256Of(data);
                string shaHex = HexOf(sha);
                _lblHash.Text = string.Format("{0:N0} bytes  |  SHA-256: {1}", data.Length, shaHex);

                if (BytesEqual(sha, _manifest.OutputSha256) || MatchesWithDefaultFov(data, _manifest.OutputSha256)) {
                    _lblStatus.Text = "Already patched.";
                    _lblStatus.ForeColor = Color.DarkBlue;
                    _btnPatch.Enabled = false;
                } else if (data.Length == _manifest.InputSize &&
                    (BytesEqual(sha, _manifest.InputSha256) || MatchesWithDefaultFov(data, _manifest.InputSha256))) {
                    _lblStatus.Text = "Ready (unpacked 2002 Beta igi2.exe).";
                    _lblStatus.ForeColor = Color.DarkGreen;
                    _btnPatch.Enabled = true;
                } else if (_stockDelta != null && data.Length == _stockDelta.StockSize && BytesEqual(sha, _stockDelta.StockSha256)) {
                    _lblStatus.Text = "Ready (original 2002 Beta igi2.exe).";
                    _lblStatus.ForeColor = Color.DarkGreen;
                    _btnPatch.Enabled = true;
                } else if (data.Length == SafeDiscBetaSize || shaHex == SafeDiscBetaSha256) {
                    _lblStatus.Text = "Stock SafeDisc EXE detected (delta not embedded in this build).";
                    _lblStatus.ForeColor = Color.DarkGoldenrod;
                    _btnPatch.Enabled = false;
                } else {
                    _lblStatus.Text = "Unsupported igi2.exe version.";
                    _lblStatus.ForeColor = Color.Firebrick;
                    _btnPatch.Enabled = false;
                }
            } catch (Exception ex) {
                _lblStatus.Text = "Could not read file.";
                _lblStatus.ForeColor = Color.Firebrick;
                _lblHash.Text = ex.Message;
                _btnPatch.Enabled = false;
            }
        }

        private void ApplyPatch() {
            string path = (_txtPath.Text ?? string.Empty).Trim();
            if (!File.Exists(path)) return;

            try {
                byte[] src = File.ReadAllBytes(path);
                byte[] srcSha = Sha256Of(src);
                byte[] patchedBytes;
                byte[] expectedOutSha;

                if (src.Length == _manifest.InputSize &&
                    (BytesEqual(srcSha, _manifest.InputSha256) || MatchesWithDefaultFov(src, _manifest.InputSha256))) {
                    patchedBytes = (byte[])src.Clone();
                    foreach (var chunk in _manifest.Chunks) {
                        for (int i = 0; i < chunk.Expected.Length; i++) {
                            if (patchedBytes[chunk.Offset + i] != chunk.Expected[i])
                                throw new InvalidDataException(string.Format("Byte mismatch at 0x{0:X}.", chunk.Offset + i));
                        }
                        Buffer.BlockCopy(chunk.Patched, 0, patchedBytes, (int)chunk.Offset, chunk.Patched.Length);
                    }
                    expectedOutSha = _manifest.OutputSha256;
                } else if (_stockDelta != null && src.Length == _stockDelta.StockSize && BytesEqual(srcSha, _stockDelta.StockSha256)) {
                    patchedBytes = _stockDelta.Apply(src);
                    expectedOutSha = _stockDelta.OutputSha256;
                } else {
                    MessageBox.Show(this, "Selected file is not a supported 2002 Beta igi2.exe.", Text,
                        MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    InspectTarget();
                    return;
                }

                byte[] outSha = Sha256Of(patchedBytes);
                if (!BytesEqual(outSha, expectedOutSha) && !MatchesWithDefaultFov(patchedBytes, expectedOutSha))
                    throw new InvalidOperationException("Output SHA-256 verification failed. File was not modified.");

                if (_chkBackup.Checked) {
                    string bakPath = path + ".bak";
                    if (!File.Exists(bakPath)) {
                        File.Copy(path, bakPath, false);
                        Log("Backup saved: " + Path.GetFileName(bakPath));
                    } else {
                        Log("Existing backup kept: " + Path.GetFileName(bakPath));
                    }
                }

                File.WriteAllBytes(path, patchedBytes);
                Log("Patched igi2.exe (" + patchedBytes.Length.ToString("N0") + " bytes).");
                Log("SHA-256: " + HexOf(outSha));

                string gameDir = Path.GetDirectoryName(path);
                if (_chkDgVoodoo.Checked && !string.IsNullOrEmpty(gameDir)) {
                    using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("dgVoodoo.conf")) {
                        if (s != null) {
                            string confOut = Path.Combine(gameDir, "dgVoodoo.conf");
                            using (var fs = File.Create(confOut)) s.CopyTo(fs);
                            Log("Wrote dgVoodoo.conf.");
                        }
                    }
                }

                string d3d8Path = string.IsNullOrEmpty(gameDir) ? string.Empty : Path.Combine(gameDir, "D3D8.dll");
                if (string.IsNullOrEmpty(d3d8Path) || !File.Exists(d3d8Path)) {
                    Log("Note: copy 32-bit D3D8.dll from dgVoodoo 2 (MS\\x86\\) into the game folder.");
                } else {
                    Log("D3D8.dll found in game folder. Ready to play.");
                }

                InspectTarget();
                MessageBox.Show(this,
                    "Patch complete.\n\nMake sure 32-bit D3D8.dll from dgVoodoo 2 is in the game folder before launching igi2.exe.",
                    Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
            } catch (Exception ex) {
                Log("Error: " + ex.Message);
                MessageBox.Show(this, ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void RestoreBackup() {
            string path = (_txtPath.Text ?? string.Empty).Trim();
            string bakPath = path + ".bak";
            if (!File.Exists(bakPath)) return;
            try {
                File.Copy(bakPath, path, true);
                Log("Restored igi2.exe from backup.");
                InspectTarget();
            } catch (Exception ex) {
                Log("Error: " + ex.Message);
                MessageBox.Show(this, ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        [STAThread]
        public static void Main() {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new PatcherForm());
        }
    }
}
