// Copyright (c) 2026 Armaghan OP Org.
// Author: Armaghan OP Org. | License: MIT
using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace IGI2BetaPatcher {
    internal static class FovNativeMem {
        private const uint PROCESS_VM_OPERATION = 0x0008;
        private const uint PROCESS_VM_READ = 0x0010;
        private const uint PROCESS_VM_WRITE = 0x0020;
        private const uint PROCESS_QUERY_INFORMATION = 0x0400;
        private const uint PAGE_READWRITE = 0x04;
        [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(uint access, bool inherit, int processId);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool ReadProcessMemory(IntPtr process, IntPtr address, [Out] byte[] buffer, int size, out int read);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool WriteProcessMemory(IntPtr process, IntPtr address, byte[] buffer, int size, out int written);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool VirtualProtectEx(IntPtr process, IntPtr address, UIntPtr size, uint protection, out uint oldProtection);
        public static IntPtr OpenForRead(int pid) { return OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, false, pid); }
        public static IntPtr OpenForWrite(int pid) { return OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, false, pid); }
        public static void Close(IntPtr handle) { CloseHandle(handle); }
        public static double ReadDouble(IntPtr handle, IntPtr address) {
            byte[] bytes = new byte[8]; int read;
            if (!ReadProcessMemory(handle, address, bytes, bytes.Length, out read) || read != bytes.Length)
                throw new InvalidOperationException("Could not read game memory (" + Marshal.GetLastWin32Error() + ").");
            return BitConverter.ToDouble(bytes, 0);
        }
        public static void WriteDouble(IntPtr handle, IntPtr address, double value) {
            uint oldProtection;
            if (!VirtualProtectEx(handle, address, (UIntPtr)8, PAGE_READWRITE, out oldProtection))
                throw new InvalidOperationException("VirtualProtectEx failed (" + Marshal.GetLastWin32Error() + ").");
            try {
                byte[] bytes = BitConverter.GetBytes(value); int written;
                if (!WriteProcessMemory(handle, address, bytes, bytes.Length, out written) || written != bytes.Length)
                    throw new InvalidOperationException("WriteProcessMemory failed (" + Marshal.GetLastWin32Error() + ").");
            } finally { uint ignored; VirtualProtectEx(handle, address, (UIntPtr)8, oldProtection, out ignored); }
        }
    }

    internal sealed class FovSettingsForm : Form {
        private const int ExpectedExeSize = 3188224;
        private const int WorldFileOffset = 0x2A5F50, WeaponFileOffset = 0x2A6448;
        private const int WorldRva = 0x2A7350, WeaponRva = 0x2A7848;
        private readonly string _exePath;
        private readonly TrackBar _worldSlider, _weaponSlider;
        private readonly NumericUpDown _worldValue, _weaponValue;
        private readonly CheckBox _syncWeapon, _liveApply;
        private readonly Label _liveStatus, _fileStatus;
        private readonly Button _saveFile;
        private readonly Timer _pollTimer;
        private bool _updating;
        private int _attachedPid;
        private long _lastLiveWriteTicks;

        public FovSettingsForm(string exePath) {
            _exePath = exePath ?? string.Empty;
            Text = "IGI 2 Beta Patcher - FOV Settings";
            Font = new Font("Segoe UI", 9f); FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false; StartPosition = FormStartPosition.CenterParent;
            ClientSize = new Size(494, 340); AutoScaleMode = AutoScaleMode.Font;
            var grpLive = new GroupBox { Text = "Live Game FOV", Location = new Point(12, 10), Size = new Size(470, 70) };
            _liveStatus = new Label { Text = "Looking for igi2.exe...", Location = new Point(12, 20), Size = new Size(340, 18), ForeColor = SystemColors.GrayText };
            var refresh = new Button { Text = "Refresh", Location = new Point(380, 16), Size = new Size(78, 25) };
            refresh.Click += (s, e) => CheckLiveProcess();
            _liveApply = new CheckBox { Text = "Apply slider changes to the running game", Checked = true, AutoSize = true, Location = new Point(12, 43) };
            grpLive.Controls.AddRange(new Control[] { _liveStatus, refresh, _liveApply });

            var grpFov = new GroupBox { Text = "Field of View (degrees)", Location = new Point(12, 88), Size = new Size(470, 174) };
            grpFov.Controls.Add(new Label { Text = "World / Camera:", Location = new Point(12, 27), Size = new Size(120, 20) });
            _worldSlider = new TrackBar { Minimum = 60, Maximum = 130, Value = 90, TickFrequency = 10, Location = new Point(136, 20), Size = new Size(250, 42) };
            _worldValue = new NumericUpDown { Minimum = 60, Maximum = 130, Value = 90, Location = new Point(394, 25), Size = new Size(62, 23) };
            grpFov.Controls.Add(new Label { Text = "Weapon / Viewmodel:", Location = new Point(12, 76), Size = new Size(126, 20) });
            _weaponSlider = new TrackBar { Minimum = 40, Maximum = 110, Value = 60, TickFrequency = 10, Location = new Point(136, 68), Size = new Size(250, 42) };
            _weaponValue = new NumericUpDown { Minimum = 40, Maximum = 110, Value = 60, Location = new Point(394, 73), Size = new Size(62, 23) };
            _syncWeapon = new CheckBox { Text = "Scale weapon FOV with world FOV", Checked = true, AutoSize = true, Location = new Point(14, 116) };
            grpFov.Controls.AddRange(new Control[] { _worldSlider, _worldValue, _weaponSlider, _weaponValue, _syncWeapon });
            grpFov.Controls.Add(new Label { Text = "Presets:", Location = new Point(14, 145), Size = new Size(52, 20) });
            AddPreset(grpFov, "Default (90 / 60)", 70, 90, 60);
            AddPreset(grpFov, "16:10 (100 / 67)", 194, 100, 67);
            AddPreset(grpFov, "16:9 (106 / 71)", 318, 106, 71);

            _fileStatus = new Label { Location = new Point(12, 271), Size = new Size(320, 36), ForeColor = SystemColors.GrayText, AutoEllipsis = true };
            _saveFile = new Button { Text = "Save to EXE", Location = new Point(334, 278), Size = new Size(94, 27), Enabled = false };
            _saveFile.Click += (s, e) => SaveFovToExe();
            var close = new Button { Text = "Close", Location = new Point(410, 309), Size = new Size(72, 27) };
            close.Click += (s, e) => Close();
            Controls.AddRange(new Control[] { grpLive, grpFov, _fileStatus, _saveFile, close }); CancelButton = close;
            _worldSlider.ValueChanged += (s, e) => OnWorldChanged(_worldSlider.Value);
            _worldValue.ValueChanged += (s, e) => OnWorldChanged((int)_worldValue.Value);
            _weaponSlider.ValueChanged += (s, e) => OnWeaponChanged(_weaponSlider.Value);
            _weaponValue.ValueChanged += (s, e) => OnWeaponChanged((int)_weaponValue.Value);
            InspectExe(); CheckLiveProcess();
            _pollTimer = new Timer { Interval = 1500 }; _pollTimer.Tick += (s, e) => CheckLiveProcess(); _pollTimer.Start();
        }

        protected override void OnFormClosed(FormClosedEventArgs e) { _pollTimer.Stop(); base.OnFormClosed(e); }
        private void AddPreset(Control parent, string text, int x, int world, int weapon) {
            var button = new Button { Text = text, Location = new Point(x, 141), Size = new Size(118, 25) };
            button.Click += (s, e) => SetFovPair(world, weapon, true); parent.Controls.Add(button);
        }
        private void OnWorldChanged(int world) {
            if (_updating) return; _updating = true; _worldSlider.Value = world; _worldValue.Value = world;
            if (_syncWeapon.Checked) { int weapon = Math.Max(40, Math.Min(110, (int)Math.Round(world * 60.0 / 90.0))); _weaponSlider.Value = weapon; _weaponValue.Value = weapon; }
            _updating = false; ApplyLiveIfEnabled();
        }
        private void OnWeaponChanged(int weapon) {
            if (_updating) return; _updating = true; _weaponSlider.Value = weapon; _weaponValue.Value = weapon; _updating = false; ApplyLiveIfEnabled();
        }
        private void SetFovPair(int world, int weapon, bool forceLive) {
            _updating = true;
            int clampedWorld = Math.Max(60, Math.Min(130, world));
            int clampedWeapon = Math.Max(40, Math.Min(110, weapon));
            _worldSlider.Value = clampedWorld; _worldValue.Value = clampedWorld;
            _weaponSlider.Value = clampedWeapon; _weaponValue.Value = clampedWeapon;
            _updating = false;
            if (forceLive) ApplyLiveIfEnabled();
        }
        private void ApplyLiveIfEnabled() { if (_liveApply.Checked && _attachedPid != 0) WriteLiveFov((int)_worldValue.Value, (int)_weaponValue.Value); }
        private static double RadToDegrees(double value) { return value * (360.0 / Math.PI); }
        private static double DegreesToRad(double value) { return value * (Math.PI / 360.0); }
        private static bool ValidPair(double world, double weapon) {
            return !double.IsNaN(world) && !double.IsInfinity(world) && world >= 30 && world <= 150 &&
                !double.IsNaN(weapon) && !double.IsInfinity(weapon) && weapon >= 20 && weapon <= 140;
        }
        private void InspectExe() {
            try {
                if (!File.Exists(_exePath) || new FileInfo(_exePath).Length != ExpectedExeSize) {
                    _fileStatus.Text = "Select a supported 3,188,224-byte Beta EXE in the main window."; _saveFile.Enabled = false; return;
                }
                double world, weapon;
                using (var stream = File.OpenRead(_exePath)) using (var reader = new BinaryReader(stream)) {
                    stream.Seek(WorldFileOffset, SeekOrigin.Begin); world = RadToDegrees(reader.ReadDouble());
                    stream.Seek(WeaponFileOffset, SeekOrigin.Begin); weapon = RadToDegrees(reader.ReadDouble());
                }
                if (!ValidPair(world, weapon)) { _fileStatus.Text = "FOV constants are outside supported ranges."; _saveFile.Enabled = false; return; }
                _fileStatus.Text = string.Format("Disk EXE: World {0:0.#}°  |  Weapon {1:0.#}°", world, weapon);
                _fileStatus.ForeColor = Color.DarkGreen; _saveFile.Enabled = true;
                if (_attachedPid == 0) SetFovPair((int)Math.Round(world), (int)Math.Round(weapon), false);
            } catch (Exception ex) { _fileStatus.Text = "Could not inspect EXE: " + ex.Message; _fileStatus.ForeColor = Color.Firebrick; _saveFile.Enabled = false; }
        }
        private void SaveFovToExe() {
            try {
                if (!File.Exists(_exePath) || new FileInfo(_exePath).Length != ExpectedExeSize) throw new InvalidDataException("The selected file is not a supported Beta EXE.");
                string backup = _exePath + ".fov.bak"; if (!File.Exists(backup)) File.Copy(_exePath, backup, false);
                using (var stream = new FileStream(_exePath, FileMode.Open, FileAccess.ReadWrite, FileShare.None)) using (var writer = new BinaryWriter(stream)) {
                    stream.Seek(WorldFileOffset, SeekOrigin.Begin); writer.Write(DegreesToRad((double)_worldValue.Value));
                    stream.Seek(WeaponFileOffset, SeekOrigin.Begin); writer.Write(DegreesToRad((double)_weaponValue.Value));
                    writer.Flush(); stream.Flush(true);
                }
                _fileStatus.Text = "Saved. Backup: " + Path.GetFileName(backup); _fileStatus.ForeColor = Color.DarkGreen;
            } catch (Exception ex) {
                _fileStatus.Text = "Save failed: " + ex.Message; _fileStatus.ForeColor = Color.Firebrick;
                MessageBox.Show(this, ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }
        private void CheckLiveProcess() {
            Process[] processes = Process.GetProcessesByName("igi2"); Process game = processes.Length == 0 ? null : processes[0];
            if (game == null) { _attachedPid = 0; _liveStatus.Text = "Game not running. Start igi2.exe for live FOV."; _liveStatus.ForeColor = SystemColors.GrayText; return; }
            try {
                if (_attachedPid == game.Id) return; IntPtr baseAddress = game.MainModule.BaseAddress;
                IntPtr handle = FovNativeMem.OpenForRead(game.Id);
                if (handle == IntPtr.Zero) { _liveStatus.Text = "Found igi2.exe (PID " + game.Id + ") — access denied."; _liveStatus.ForeColor = Color.Firebrick; return; }
                try {
                    double world = RadToDegrees(FovNativeMem.ReadDouble(handle, IntPtr.Add(baseAddress, WorldRva)));
                    double weapon = RadToDegrees(FovNativeMem.ReadDouble(handle, IntPtr.Add(baseAddress, WeaponRva)));
                    if (!ValidPair(world, weapon)) { _liveStatus.Text = "Found igi2.exe, but its FOV values are unsupported."; _liveStatus.ForeColor = Color.DarkGoldenrod; return; }
                    _attachedPid = game.Id; _liveStatus.Text = string.Format("Connected (PID {0}) — live FOV {1:0.#}° / {2:0.#}°", game.Id, world, weapon);
                    _liveStatus.ForeColor = Color.DarkGreen; SetFovPair((int)Math.Round(world), (int)Math.Round(weapon), false);
                } finally { FovNativeMem.Close(handle); }
            } catch (Exception ex) { _liveStatus.Text = "Could not query igi2.exe: " + ex.Message; _liveStatus.ForeColor = Color.DarkGoldenrod; }
        }
        private void WriteLiveFov(int world, int weapon) {
            long now = Environment.TickCount & 0x7FFFFFFF; if (now - _lastLiveWriteTicks < 50) return; _lastLiveWriteTicks = now;
            Process[] processes = Process.GetProcessesByName("igi2"); Process game = processes.Length == 0 ? null : processes[0];
            if (game == null) { _attachedPid = 0; CheckLiveProcess(); return; }
            try {
                IntPtr baseAddress = game.MainModule.BaseAddress; IntPtr handle = FovNativeMem.OpenForWrite(game.Id);
                if (handle == IntPtr.Zero) throw new InvalidOperationException("Access denied (" + Marshal.GetLastWin32Error() + ").");
                try {
                    FovNativeMem.WriteDouble(handle, IntPtr.Add(baseAddress, WorldRva), DegreesToRad(world));
                    FovNativeMem.WriteDouble(handle, IntPtr.Add(baseAddress, WeaponRva), DegreesToRad(weapon));
                    _attachedPid = game.Id; _liveStatus.Text = string.Format("Connected (PID {0}) — live FOV {1}° / {2}°", game.Id, world, weapon); _liveStatus.ForeColor = Color.DarkGreen;
                } finally { FovNativeMem.Close(handle); }
            } catch (Exception ex) { _liveStatus.Text = "Live write failed: " + ex.Message; _liveStatus.ForeColor = Color.Firebrick; }
        }
    }
}
