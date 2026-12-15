using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace SanabiTrainer
{
    internal static class Native
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern IntPtr OpenProcess(uint desiredAccess, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, int processId);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool ReadProcessMemory(IntPtr process, IntPtr baseAddress, [Out] byte[] buffer, IntPtr size, out IntPtr bytesRead);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool WriteProcessMemory(IntPtr process, IntPtr baseAddress, byte[] buffer, IntPtr size, out IntPtr bytesWritten);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool VirtualProtectEx(IntPtr process, IntPtr address, IntPtr size, uint newProtect, out uint oldProtect);

        [DllImport("user32.dll")]
        internal static extern short GetAsyncKeyState(int vKey);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool RegisterHotKey(IntPtr window, int id, uint modifiers, uint virtualKey);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool UnregisterHotKey(IntPtr window, int id);

        [DllImport("dwmapi.dll")]
        internal static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern IntPtr CreateToolhelp32Snapshot(uint flags, int processId);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool Process32FirstW(IntPtr snapshot, ref PROCESSENTRY32W entry);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool Process32NextW(IntPtr snapshot, ref PROCESSENTRY32W entry);

        [DllImport("psapi.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool EnumProcessModulesEx(IntPtr process, [Out] IntPtr[] modules, int moduleCountBytes, out int bytesNeeded, uint filterFlag);

        [DllImport("psapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern uint GetModuleBaseNameW(IntPtr process, IntPtr module, StringBuilder name, int nameSize);

        [DllImport("psapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern uint GetModuleFileNameExW(IntPtr process, IntPtr module, StringBuilder fileName, int fileNameSize);

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool EnumWindows(EnumWindowsProc callback, IntPtr lParam);

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern int GetWindowTextW(IntPtr hwnd, StringBuilder text, int maxCount);

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern int GetClassNameW(IntPtr hwnd, StringBuilder className, int maxCount);

        [DllImport("user32.dll", SetLastError = true)]
        internal static extern int GetWindowTextLengthW(IntPtr hwnd);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool IsWindowVisible(IntPtr hwnd);

        [DllImport("user32.dll")]
        internal static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint processId);

        internal delegate bool EnumWindowsProc(IntPtr hwnd, IntPtr lParam);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal struct PROCESSENTRY32W
        {
            public uint dwSize;
            public uint cntUsage;
            public uint th32ProcessID;
            public IntPtr th32DefaultHeapID;
            public uint th32ModuleID;
            public uint cntThreads;
            public uint th32ParentProcessID;
            public int pcPriClassBase;
            public uint dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szExeFile;
        }
    }

    internal static class Hex
    {
        public static byte[] ToBytes(string text)
        {
            if (text == null) throw new ArgumentNullException("text");
            string clean = text.Replace(" ", "").Replace("-", "").Replace("\r", "").Replace("\n", "");
            if (clean.Length % 2 != 0) throw new ArgumentException("bad hex");
            byte[] result = new byte[clean.Length / 2];
            for (int i = 0; i < result.Length; i++)
            {
                result[i] = Convert.ToByte(clean.Substring(i * 2, 2), 16);
            }
            return result;
        }

        public static bool Equal(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false;
            return true;
        }
    }

    internal static class Diag
    {
        public static bool Enabled;
        private static string _logPath;

        public static void Log(string message)
        {
            if (!Enabled) return;
            string line = DateTime.Now.ToString("HH:mm:ss.fff") + " " + message;
            try { Console.Error.WriteLine(line); }
            catch { }
            try
            {
                if (_logPath == null) _logPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "trainer-debug.log");
                File.AppendAllText(_logPath, line + Environment.NewLine);
            }
            catch { }
        }
    }

    internal enum DetectionState
    {
        NotFound,
        GameLoading,
        AccessDenied,
        Error,
        Found
    }

    internal sealed class DetectResult
    {
        public DetectionState State;
        public int ProcessId;
        public string ExeName = "";
        public string ExePath = "";
        public long ModuleBase;
        public string Detail = "";
    }

    internal static class GameDetector
    {
        private struct ProcessEntry
        {
            public int Id;
            public string Name;
        }

        private sealed class ProbeResult
        {
            public bool AccessDenied;
            public bool Failed;
            public bool HasGameAssembly;
            public long ModuleBase;
            public string ExePath;
            public string Detail;
        }

        private static bool IsLikelyGameExe(string name)
        {
            if (string.IsNullOrEmpty(name)) return false;
            string lower = name.ToLowerInvariant();
            if (lower == "snb.exe" || lower == "sanabi.exe") return true;
            if (lower.EndsWith(".exe") && lower.IndexOf("sanabi", StringComparison.Ordinal) >= 0) return true;
            if (lower.EndsWith(".exe") && lower.StartsWith("snb", StringComparison.Ordinal)) return true;
            return false;
        }

        private static bool IsLikelyGameTitle(string title)
        {
            if (string.IsNullOrEmpty(title)) return false;
            if (title.IndexOf("SANABI", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            if (title.IndexOf("闪避刺客", StringComparison.Ordinal) >= 0) return true;
            string trimmed = title.Trim();
            return string.Equals(trimmed, "SNB", StringComparison.OrdinalIgnoreCase);
        }

        private static List<ProcessEntry> EnumerateProcesses()
        {
            List<ProcessEntry> list = new List<ProcessEntry>();
            IntPtr snapshot = Native.CreateToolhelp32Snapshot(0x00000002u, 0);
            if (snapshot == new IntPtr(-1))
            {
                Diag.Log("CreateToolhelp32Snapshot failed, win32=" + Marshal.GetLastWin32Error());
                return null;
            }
            try
            {
                Native.PROCESSENTRY32W entry = new Native.PROCESSENTRY32W();
                entry.dwSize = (uint)Marshal.SizeOf(typeof(Native.PROCESSENTRY32W));
                if (Native.Process32FirstW(snapshot, ref entry))
                {
                    do
                    {
                        list.Add(new ProcessEntry { Id = (int)entry.th32ProcessID, Name = entry.szExeFile });
                        entry.dwSize = (uint)Marshal.SizeOf(typeof(Native.PROCESSENTRY32W));
                    }
                    while (Native.Process32NextW(snapshot, ref entry));
                }
            }
            finally
            {
                Native.CloseHandle(snapshot);
            }
            return list;
        }

        private static ProbeResult ProbeProcess(int processId)
        {
            IntPtr handle = Native.OpenProcess(0x0410, false, processId);
            if (handle == IntPtr.Zero)
            {
                int error = Marshal.GetLastWin32Error();
                bool denied = error == 5;
                return new ProbeResult
                {
                    AccessDenied = denied,
                    Failed = !denied,
                    Detail = "OpenProcess failed, win32=" + error
                };
            }
            try
            {
                int capacity = 1024;
                int needed = 0;
                IntPtr[] modules = null;
                bool ok = false;
                for (int attempt = 0; attempt < 2; attempt++)
                {
                    modules = new IntPtr[capacity];
                    int bytes = IntPtr.Size * capacity;
                    needed = 0;
                    ok = Native.EnumProcessModulesEx(handle, modules, bytes, out needed, 0x03u);
                    if (needed > bytes)
                    {
                        capacity = needed / IntPtr.Size + 64;
                        continue;
                    }
                    break;
                }
                if (!ok)
                {
                    return new ProbeResult
                    {
                        Failed = true,
                        Detail = "EnumProcessModulesEx failed, win32=" + Marshal.GetLastWin32Error()
                    };
                }
                int count = needed / IntPtr.Size;
                string exePath = null;
                for (int i = 0; i < count && i < modules.Length; i++)
                {
                    StringBuilder moduleName = new StringBuilder(260);
                    uint length = Native.GetModuleBaseNameW(handle, modules[i], moduleName, moduleName.Capacity);
                    if (length == 0) continue;
                    if (exePath == null && i == 0)
                    {
                        StringBuilder fullPath = new StringBuilder(1024);
                        if (Native.GetModuleFileNameExW(handle, modules[i], fullPath, fullPath.Capacity) > 0)
                        {
                            exePath = fullPath.ToString();
                        }
                    }
                    if (string.Equals(moduleName.ToString(), "GameAssembly.dll", StringComparison.OrdinalIgnoreCase))
                    {
                        return new ProbeResult
                        {
                            HasGameAssembly = true,
                            ModuleBase = modules[i].ToInt64(),
                            ExePath = exePath
                        };
                    }
                }
                return new ProbeResult
                {
                    ExePath = exePath,
                    Detail = "GameAssembly.dll not loaded yet"
                };
            }
            finally
            {
                Native.CloseHandle(handle);
            }
        }

        private static DetectResult MakeResult(int processId, string exeName, ProbeResult probe)
        {
            DetectResult result = new DetectResult();
            result.ProcessId = processId;
            result.ExeName = exeName ?? "";
            result.ExePath = probe.ExePath ?? "";
            result.ModuleBase = probe.ModuleBase;
            result.Detail = probe.Detail ?? "";
            if (probe.AccessDenied)
            {
                result.State = DetectionState.AccessDenied;
            }
            else if (probe.HasGameAssembly)
            {
                result.State = DetectionState.Found;
            }
            else if (probe.Failed)
            {
                result.State = DetectionState.Error;
            }
            else
            {
                result.State = DetectionState.GameLoading;
            }
            return result;
        }

        private static List<int> GetWindowTitleProcessIds()
        {
            List<int> processIds = new List<int>();
            Native.EnumWindows(delegate(IntPtr hwnd, IntPtr lParam)
            {
                if (!Native.IsWindowVisible(hwnd)) return true;
                StringBuilder className = new StringBuilder(256);
                if (Native.GetClassNameW(hwnd, className, className.Capacity) <= 0) return true;
                if (!string.Equals(className.ToString(), "UnityWndClass", StringComparison.OrdinalIgnoreCase)) return true;
                int length = Native.GetWindowTextLengthW(hwnd);
                if (length <= 0) return true;
                StringBuilder title = new StringBuilder(length + 1);
                if (Native.GetWindowTextW(hwnd, title, title.Capacity) <= 0) return true;
                if (!IsLikelyGameTitle(title.ToString())) return true;
                uint processId;
                Native.GetWindowThreadProcessId(hwnd, out processId);
                if (processId != 0) processIds.Add((int)processId);
                return true;
            }, IntPtr.Zero);
            return processIds;
        }

        public static DetectResult Detect()
        {
            List<ProcessEntry> entries = EnumerateProcesses();
            if (entries == null)
            {
                return new DetectResult { State = DetectionState.Error, Detail = "无法枚举系统进程" };
            }

            int selfId = Process.GetCurrentProcess().Id;
            DetectResult loading = null;
            DetectResult denied = null;
            DetectResult error = null;
            HashSet<int> inspected = new HashSet<int>();

            for (int i = 0; i < entries.Count; i++)
            {
                ProcessEntry entry = entries[i];
                if (entry.Id == selfId) continue;
                if (!IsLikelyGameExe(entry.Name)) continue;
                inspected.Add(entry.Id);
                ProbeResult probe = ProbeProcess(entry.Id);
                DetectResult result = MakeResult(entry.Id, entry.Name, probe);
                if (result.State == DetectionState.Found)
                {
                    Diag.Log("detect found game pid=" + entry.Id + " exe=" + entry.Name + " base=0x" + result.ModuleBase.ToString("X") + " path=" + result.ExePath);
                    return result;
                }
                if (result.State == DetectionState.AccessDenied)
                {
                    Diag.Log("detect access denied pid=" + entry.Id + " exe=" + entry.Name + " " + result.Detail);
                    if (denied == null) denied = result;
                }
                else if (result.State == DetectionState.GameLoading)
                {
                    if (loading == null) loading = result;
                }
                else if (result.State == DetectionState.Error)
                {
                    if (error == null) error = result;
                }
            }

            // 兜底：当进程名与预期不同（例如被重命名）时，按游戏窗口标题查找。
            List<int> titleProcessIds = GetWindowTitleProcessIds();
            for (int i = 0; i < titleProcessIds.Count; i++)
            {
                int processId = titleProcessIds[i];
                if (processId == selfId || inspected.Contains(processId)) continue;
                inspected.Add(processId);
                string exeName = "";
                for (int j = 0; j < entries.Count; j++)
                {
                    if (entries[j].Id == processId) { exeName = entries[j].Name; break; }
                }
                if (exeName == "")
                {
                    try { exeName = Process.GetProcessById(processId).ProcessName + ".exe"; }
                    catch { continue; }
                }
                ProbeResult probe = ProbeProcess(processId);
                if (!probe.HasGameAssembly) continue;
                DetectResult result = MakeResult(processId, exeName, probe);
                if (result.State == DetectionState.Found)
                {
                    Diag.Log("detect found game by window title pid=" + processId + " exe=" + exeName + " base=0x" + result.ModuleBase.ToString("X"));
                    return result;
                }
            }

            if (denied != null) return denied;
            if (loading != null) return loading;
            if (error != null) return error;
            return new DetectResult { State = DetectionState.NotFound, Detail = "未找到 SNB.exe" };
        }
    }

    internal sealed class PatchDef
    {
        public readonly uint Rva;
        public readonly byte[] Check;
        public readonly byte[] Patched;

        public PatchDef(uint rva, string checkHex, string patchedHex)
        {
            Rva = rva;
            Check = Hex.ToBytes(checkHex);
            Patched = Hex.ToBytes(patchedHex);
            if (Patched.Length > Check.Length) throw new ArgumentException("patched bytes longer than check bytes");
        }

        public byte[] OriginalOverwritten()
        {
            byte[] result = new byte[Patched.Length];
            Array.Copy(Check, result, result.Length);
            return result;
        }
    }

    internal sealed class FeatureDef
    {
        public string Title;
        public string Desc;
        public string Hotkey;
        public int VirtualKey;
        public PatchDef[] Patches;
        public bool IsOn;
    }

    internal sealed class GameMemory : IDisposable
    {
        private const uint ProcessAccess = 0x0008 | 0x0010 | 0x0020 | 0x0400; // VM_OPERATION | VM_READ | VM_WRITE | QUERY_INFORMATION
        private const uint PageExecuteReadWrite = 0x40;

        private IntPtr _handle;
        private Process _process;
        private long _base;

        public string ExeName { get; private set; }
        public string LastError { get; private set; }

        public bool IsAttached
        {
            get { return _handle != IntPtr.Zero && Alive; }
        }

        public bool Alive
        {
            get
            {
                try { return _process != null && !_process.HasExited; }
                catch { return false; }
            }
        }

        public int ProcessId
        {
            get { return _process == null ? 0 : _process.Id; }
        }

        public bool TryAttach(int processId, long moduleBase, string exeName)
        {
            LastError = null;
            Dispose();
            Process process = null;
            try
            {
                process = Process.GetProcessById(processId);
                if (process == null || process.HasExited)
                {
                    LastError = "游戏进程已退出";
                    Diag.Log("attach skipped: process exited");
                    if (process != null) process.Dispose();
                    return false;
                }
                if (moduleBase == 0)
                {
                    LastError = "GameAssembly.dll 模块地址无效";
                    Diag.Log("attach failed: invalid GameAssembly.dll base");
                    process.Dispose();
                    return false;
                }

                IntPtr handle = Native.OpenProcess(ProcessAccess, false, processId);
                if (handle == IntPtr.Zero)
                {
                    int error = Marshal.GetLastWin32Error();
                    LastError = "无法打开游戏进程（Win32 " + error + "）";
                    Diag.Log("OpenProcess failed, win32=" + error);
                    process.Dispose();
                    return false;
                }

                _handle = handle;
                _process = process;
                _base = moduleBase;
                ExeName = exeName ?? "";

                byte[] mz = ReadRaw(0, 2);
                if (mz == null || mz[0] != (byte)'M' || mz[1] != (byte)'Z')
                {
                    LastError = "GameAssembly.dll 校验失败";
                    Diag.Log("attach failed: MZ check failed at module base");
                    Dispose();
                    return false;
                }
                Diag.Log("attached pid=" + processId + " exe=" + ExeName + " base=0x" + moduleBase.ToString("X"));
                return true;
            }
            catch (Exception exception)
            {
                LastError = exception.Message;
                Diag.Log("attach exception: " + exception.Message);
                if (process != null)
                {
                    try { process.Dispose(); } catch { }
                }
                Dispose();
                return false;
            }
        }

        private byte[] ReadRaw(long rva, int count)
        {
            byte[] buffer = new byte[count];
            IntPtr read;
            if (!Native.ReadProcessMemory(_handle, new IntPtr(_base + rva), buffer, new IntPtr(count), out read)) return null;
            if (read.ToInt64() != count) return null;
            return buffer;
        }

        public byte[] Read(long rva, int count)
        {
            if (_handle == IntPtr.Zero) return null;
            return ReadRaw(rva, count);
        }

        public bool Write(long rva, byte[] data)
        {
            if (_handle == IntPtr.Zero) return false;
            IntPtr address = new IntPtr(_base + rva);
            uint oldProtect;
            if (!Native.VirtualProtectEx(_handle, address, new IntPtr(data.Length), PageExecuteReadWrite, out oldProtect)) return false;

            IntPtr written;
            bool ok = Native.WriteProcessMemory(_handle, address, data, new IntPtr(data.Length), out written)
                      && written.ToInt64() == data.Length;
            uint ignored;
            Native.VirtualProtectEx(_handle, address, new IntPtr(data.Length), oldProtect, out ignored);
            return ok;
        }

        public void Dispose()
        {
            if (_handle != IntPtr.Zero)
            {
                Native.CloseHandle(_handle);
                _handle = IntPtr.Zero;
            }
            _process = null;
            _base = 0;
            ExeName = null;
        }
    }

    internal sealed class FeatureRow : Control
    {
        private bool _on;
        private bool _available;
        private bool _hover;
        private string _title = "";
        private string _desc = "";
        private string _hotkey = "";
        private readonly Font _titleFont;
        private readonly Font _descFont;
        private readonly Font _hotkeyFont;

        private static readonly Color Bg = Color.FromArgb(21, 23, 28);
        private static readonly Color CardOff = Color.FromArgb(30, 33, 41);
        private static readonly Color CardHover = Color.FromArgb(36, 41, 50);
        private static readonly Color CardOn = Color.FromArgb(24, 43, 44);
        private static readonly Color BorderOff = Color.FromArgb(47, 52, 62);
        private static readonly Color BorderHover = Color.FromArgb(68, 78, 96);
        private static readonly Color Accent = Color.FromArgb(38, 224, 208);
        private static readonly Color TextMain = Color.FromArgb(238, 246, 255);
        private static readonly Color TextDesc = Color.FromArgb(143, 153, 170);
        private static readonly Color DisabledText = Color.FromArgb(110, 118, 132);

        public event EventHandler ToggleRequested;

        public FeatureRow()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer |
                     ControlStyles.ResizeRedraw, true);
            BackColor = Bg;
            Cursor = Cursors.Hand;
            _titleFont = new Font("Microsoft YaHei UI", 10.5f, FontStyle.Bold, GraphicsUnit.Point);
            _descFont = new Font("Microsoft YaHei UI", 9f, FontStyle.Regular, GraphicsUnit.Point);
            _hotkeyFont = new Font("Consolas", 8.5f, FontStyle.Bold, GraphicsUnit.Point);
        }

        public string Title { get { return _title; } set { _title = value; Invalidate(); } }
        public string Desc { get { return _desc; } set { _desc = value; Invalidate(); } }
        public string Hotkey { get { return _hotkey; } set { _hotkey = value; Invalidate(); } }
        public bool OnState { get { return _on; } }

        public void SetOn(bool on)
        {
            if (_on != on)
            {
                _on = on;
                Invalidate();
            }
        }

        public void SetAvailable(bool available)
        {
            if (_available != available)
            {
                _available = available;
                Cursor = available ? Cursors.Hand : Cursors.Default;
                Invalidate();
            }
        }

        protected override void OnMouseEnter(EventArgs e)
        {
            _hover = true;
            Invalidate();
            base.OnMouseEnter(e);
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            _hover = false;
            Invalidate();
            base.OnMouseLeave(e);
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            if (e.Button == MouseButtons.Left && _available)
            {
                EventHandler handler = ToggleRequested;
                if (handler != null) handler(this, EventArgs.Empty);
            }
            base.OnMouseDown(e);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _titleFont.Dispose();
                _descFont.Dispose();
                _hotkeyFont.Dispose();
            }
            base.Dispose(disposing);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            float s = g.DpiX / 96f;
            if (s <= 0f) s = 1f;

            RectangleF card = new RectangleF(0.5f, 0.5f, Width - 1f, Height - 1f);
            Color cardColor = !_available ? Color.FromArgb(26, 29, 35) : (_on ? CardOn : (_hover ? CardHover : CardOff));
            Color borderColor = !_available ? Color.FromArgb(39, 43, 51) : (_on ? Accent : (_hover ? BorderHover : BorderOff));

            using (GraphicsPath path = RoundedRect(card, 10f * s))
            {
                using (SolidBrush brush = new SolidBrush(cardColor)) g.FillPath(brush, path);
                using (Pen pen = new Pen(borderColor, _on ? 1.6f * s : 1f * s)) g.DrawPath(pen, path);
            }

            float switchX = 18f * s;
            float switchY = (Height - 24f * s) / 2f;
            RectangleF track = new RectangleF(switchX, switchY, 46f * s, 24f * s);
            using (GraphicsPath path = RoundedRect(track, 12f * s))
            {
                Color trackColor = !_available ? Color.FromArgb(44, 49, 58) : (_on ? Accent : Color.FromArgb(55, 62, 75));
                using (SolidBrush brush = new SolidBrush(trackColor)) g.FillPath(brush, path);
                if (!_on)
                {
                    using (Pen pen = new Pen(_available ? Color.FromArgb(82, 92, 110) : Color.FromArgb(58, 63, 74), 1f * s))
                        g.DrawPath(pen, path);
                }
            }

            float knobX = _on ? track.Right - 21f * s : track.Left + 3f * s;
            RectangleF knob = new RectangleF(knobX, switchY + 3f * s, 18f * s, 18f * s);
            using (SolidBrush brush = new SolidBrush(_available
                ? (_on ? Color.FromArgb(8, 25, 26) : Color.FromArgb(212, 219, 230))
                : Color.FromArgb(86, 93, 106)))
            {
                g.FillEllipse(brush, knob);
            }

            Color titleColor = _available ? TextMain : DisabledText;
            Color descColor = _available ? TextDesc : Color.FromArgb(86, 93, 106);
            TextRenderer.DrawText(g, _title, _titleFont,
                new Point((int)Math.Round(79f * s), (int)Math.Round(9f * s)),
                titleColor, TextFormatFlags.NoPadding | TextFormatFlags.SingleLine);
            TextRenderer.DrawText(g, _desc, _descFont,
                new Point((int)Math.Round(80f * s), (int)Math.Round(34f * s)),
                descColor, TextFormatFlags.NoPadding | TextFormatFlags.SingleLine);

            RectangleF badge = new RectangleF(Width - 63f * s, (Height - 24f * s) / 2f, 45f * s, 24f * s);
            using (GraphicsPath path = RoundedRect(badge, 6f * s))
            {
                Color fill = !_available ? Color.FromArgb(28, 32, 39) : (_on ? Color.FromArgb(20, 58, 55) : Color.FromArgb(28, 33, 41));
                Color edge = _available ? Accent : Color.FromArgb(70, 78, 92);
                using (SolidBrush brush = new SolidBrush(fill)) g.FillPath(brush, path);
                using (Pen pen = new Pen(edge, 1f * s)) g.DrawPath(pen, path);
            }
            TextRenderer.DrawText(g, _hotkey, _hotkeyFont, Rectangle.Round(badge),
                _available ? Accent : Color.FromArgb(90, 98, 112),
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine);
        }

        private static GraphicsPath RoundedRect(RectangleF rect, float radius)
        {
            float diameter = radius * 2f;
            if (diameter > rect.Width) diameter = rect.Width;
            if (diameter > rect.Height) diameter = rect.Height;
            GraphicsPath path = new GraphicsPath();
            path.AddArc(rect.X, rect.Y, diameter, diameter, 180f, 90f);
            path.AddArc(rect.Right - diameter, rect.Y, diameter, diameter, 270f, 90f);
            path.AddArc(rect.Right - diameter, rect.Bottom - diameter, diameter, diameter, 0f, 90f);
            path.AddArc(rect.X, rect.Bottom - diameter, diameter, diameter, 90f, 90f);
            path.CloseFigure();
            return path;
        }
    }

    internal sealed class MainForm : Form
    {
        private const string GameVersionText = "Steam v1.3.53";
        private const int HotkeyIdBase = 0x5A00;
        private const int WmHotkey = 0x0312;
        private const uint ModNoRepeat = 0x4000;

        private readonly GameMemory _memory = new GameMemory();
        private readonly List<FeatureDef> _features = new List<FeatureDef>();
        private FeatureRow[] _rows;
        private System.Windows.Forms.Timer _timer;
        private bool[] _keyDown;
        private bool _busy;
        private bool _connected;
        private bool _compatible;
        private DateTime _lastConnectAttemptUtc = DateTime.MinValue;
        private DetectResult _detectResult;
        private string _lastDetectionMessageKey;
        private bool[] _hotkeyRegistered;
        private readonly float _uiScale;

        private Label _statusLabel;
        private Label _statusDetail;
        private Label _messageLabel;
        private Button _allOffButton;
        private Button _detectButton;

        private static readonly Color Accent = Color.FromArgb(38, 224, 208);
        private static readonly Color TextMain = Color.FromArgb(238, 246, 255);
        private static readonly Color TextMuted = Color.FromArgb(138, 149, 166);
        private static readonly Color ErrorColor = Color.FromArgb(255, 108, 108);
        private static readonly Color WindowBg = Color.FromArgb(21, 23, 28);

        public MainForm()
        {
            try { Icon = System.Drawing.Icon.ExtractAssociatedIcon(Application.ExecutablePath); }
            catch { }
            _uiScale = DetectUiScale();
            BuildFeatures();
            BuildUi();
            Diag.Log("ui scale=" + _uiScale.ToString("0.###") + " client=" + ClientSize.Width + "x" + ClientSize.Height);
            _timer = new System.Windows.Forms.Timer();
            _timer.Interval = 50;
            _timer.Tick += Timer_Tick;
            _timer.Start();
            UpdateConnectionUi();
        }

        private static float DetectUiScale()
        {
            try
            {
                using (Graphics screen = Graphics.FromHwnd(IntPtr.Zero))
                {
                    float scale = screen.DpiX / 96f;
                    if (scale > 0f) return scale;
                }
            }
            catch { }
            return 1f;
        }

        private int Px(float value)
        {
            return (int)Math.Round(value * _uiScale);
        }

        private Point Pt(float x, float y)
        {
            return new Point(Px(x), Px(y));
        }

        private Size Sz(float width, float height)
        {
            return new Size(Px(width), Px(height));
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            try
            {
                int dark = 1;
                Native.DwmSetWindowAttribute(Handle, 20, ref dark, 4);
                Native.DwmSetWindowAttribute(Handle, 19, ref dark, 4);
            }
            catch { }
            RegisterHotkeys();
        }

        protected override void OnHandleDestroyed(EventArgs e)
        {
            if (_hotkeyRegistered != null)
            {
                for (int i = 0; i < _hotkeyRegistered.Length; i++)
                {
                    if (_hotkeyRegistered[i])
                    {
                        Native.UnregisterHotKey(Handle, HotkeyIdBase + i);
                        _hotkeyRegistered[i] = false;
                    }
                }
            }
            base.OnHandleDestroyed(e);
        }

        private void RegisterHotkeys()
        {
            if (_hotkeyRegistered == null) _hotkeyRegistered = new bool[_features.Count];
            for (int i = 0; i < _features.Count; i++)
            {
                if (_hotkeyRegistered[i]) continue;
                bool ok = Native.RegisterHotKey(Handle, HotkeyIdBase + i, ModNoRepeat, (uint)_features[i].VirtualKey);
                _hotkeyRegistered[i] = ok;
                Diag.Log("RegisterHotKey " + _features[i].Hotkey + " => " + ok +
                         (ok ? "" : " err=" + Marshal.GetLastWin32Error()));
            }
        }

        protected override void WndProc(ref Message message)
        {
            if (message.Msg == WmHotkey)
            {
                int id = message.WParam.ToInt32();
                int index = id - HotkeyIdBase;
                if (index >= 0 && index < _features.Count)
                {
                    if (_connected && _compatible)
                    {
                        ToggleFeature(index);
                    }
                    else if (_connected)
                    {
                        SetMessage("游戏版本不受支持，无法修改。", true);
                    }
                    else
                    {
                        SetMessage("请先启动游戏。", true);
                    }
                    return;
                }
            }
            base.WndProc(ref message);
        }

        private void BuildFeatures()
        {
            _features.Add(new FeatureDef
            {
                Title = "无限生命",
                Desc = "生命值不会减少：攻击、跌落、激光与事件伤害免疫",
                Hotkey = "F1",
                VirtualKey = 0x70,
                Patches = new PatchDef[]
                {
                    new PatchDef(0x8DFB70u, "48895C2408488974", "C3"),
                    new PatchDef(0x8DFCD0u, "48895C2408488974", "C3"),
                    new PatchDef(0x8DFE30u, "48895C2408488974", "C3"),
                    new PatchDef(0x8E0000u, "48895C2408488974", "C3"),
                    new PatchDef(0x8D0E10u, "48895C240848896C", "C3")
                }
            });

            _features.Add(new FeatureDef
            {
                Title = "无敌",
                Desc = "免疫伤害、击退与受击硬直（正传与外传均生效）",
                Hotkey = "F2",
                VirtualKey = 0x71,
                Patches = new PatchDef[]
                {
                    new PatchDef(0x4B91B0u, "4883EC2880B90902", "B001C3"),
                    new PatchDef(0x4B93A0u, "40534883EC20488B", "B001C3"),
                    new PatchDef(0x4EA4C0u, "4883EC2880B90902", "B001C3"),
                    new PatchDef(0x4EA760u, "488B01488B90C802", "B001C3"),
                    new PatchDef(0x494690u, "48895C2410574883", "B001C3"),
                    new PatchDef(0x55F8B0u, "80B90A0200000075", "B001C3")
                }
            });

            _features.Add(new FeatureDef
            {
                Title = "无限跳跃",
                Desc = "空中可以重复跳跃，不再受落地与冲刺次数限制",
                Hotkey = "F3",
                VirtualKey = 0x72,
                Patches = new PatchDef[]
                {
                    new PatchDef(0x4902DBu, "7608B0014883", "9090"),
                    new PatchDef(0x4D6938u, "761080BB9C08", "9090")
                }
            });

            _features.Add(new FeatureDef
            {
                Title = "一击必杀",
                Desc = "玩家攻击命中敌人时造成极高伤害",
                Hotkey = "F4",
                VirtualKey = 0x73,
                Patches = new PatchDef[]
                {
                    // 先写代码洞，再改写跳转，避免中间状态跳到未写入的代码洞。
                    new PatchDef(0x4EE900u, "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", "41B9FFFFFF7F49FFA260030000909090"),
                    new PatchDef(0x4EFFE0u, "49FFA260030000", "E91BE9FFFF9090")
                }
            });
        }

        private void BuildUi()
        {
            AutoScaleMode = AutoScaleMode.None;
            Text = "闪避刺客 SANABI 修改器";
            ClientSize = Sz(520, 592);
            BackColor = WindowBg;
            ForeColor = TextMain;
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Regular, GraphicsUnit.Point);

            Label title = new Label();
            title.Text = "闪避刺客";
            title.Font = new Font("Microsoft YaHei UI", 22f, FontStyle.Bold, GraphicsUnit.Point);
            title.ForeColor = Color.White;
            title.AutoSize = true;
            title.Location = Pt(26, 16);
            title.BackColor = WindowBg;
            Controls.Add(title);

            Label subtitle = new Label();
            subtitle.Text = "SANABI · 游戏修改器";
            subtitle.Font = new Font("Microsoft YaHei UI", 9.5f, FontStyle.Regular, GraphicsUnit.Point);
            subtitle.ForeColor = Accent;
            subtitle.AutoSize = true;
            subtitle.Location = Pt(30, 63);
            subtitle.BackColor = WindowBg;
            Controls.Add(subtitle);

            Label version = new Label();
            version.Text = "适配版本：" + GameVersionText;
            version.Font = new Font("Microsoft YaHei UI", 8.5f, FontStyle.Regular, GraphicsUnit.Point);
            version.ForeColor = TextMuted;
            version.AutoSize = true;
            version.Location = Pt(30, 86);
            version.BackColor = WindowBg;
            Controls.Add(version);

            _statusLabel = new Label();
            _statusLabel.AutoSize = false;
            _statusLabel.Size = Sz(200, 26);
            _statusLabel.Location = Pt(290, 28);
            _statusLabel.TextAlign = ContentAlignment.MiddleRight;
            _statusLabel.Font = new Font("Microsoft YaHei UI", 10f, FontStyle.Bold, GraphicsUnit.Point);
            _statusLabel.ForeColor = TextMuted;
            _statusLabel.BackColor = WindowBg;
            Controls.Add(_statusLabel);

            _statusDetail = new Label();
            _statusDetail.AutoSize = false;
            _statusDetail.Size = Sz(220, 20);
            _statusDetail.Location = Pt(270, 57);
            _statusDetail.TextAlign = ContentAlignment.MiddleRight;
            _statusDetail.Font = new Font("Microsoft YaHei UI", 8.5f, FontStyle.Regular, GraphicsUnit.Point);
            _statusDetail.ForeColor = TextMuted;
            _statusDetail.BackColor = WindowBg;
            Controls.Add(_statusDetail);

            Panel separator = new Panel();
            separator.BackColor = Color.FromArgb(42, 47, 58);
            separator.Location = Pt(28, 108);
            separator.Size = new Size(Px(464), Math.Max(1, Px(1)));
            Controls.Add(separator);

            float y = 124f;
            _rows = new FeatureRow[_features.Count];
            for (int i = 0; i < _features.Count; i++)
            {
                FeatureDef feature = _features[i];
                FeatureRow row = new FeatureRow();
                row.Title = feature.Title;
                row.Desc = feature.Desc;
                row.Hotkey = feature.Hotkey;
                row.Location = Pt(28, y);
                row.Size = Sz(464, 66);
                row.SetAvailable(false);
                int index = i;
                row.ToggleRequested += delegate { ToggleFeature(index); };
                Controls.Add(row);
                _rows[i] = row;
                y += 76f;
            }

            Label hint1 = new Label();
            hint1.Text = "先启动游戏，修改器会自动检测游戏程序。F1 ~ F4 可在游戏内直接开关。";
            hint1.Font = new Font("Microsoft YaHei UI", 8.5f, FontStyle.Regular, GraphicsUnit.Point);
            hint1.ForeColor = TextMuted;
            hint1.AutoSize = true;
            hint1.Location = Pt(30, 448);
            hint1.BackColor = WindowBg;
            Controls.Add(hint1);

            Label hint2 = new Label();
            hint2.Text = "退出修改器时会自动还原全部补丁；仅建议单人模式使用。";
            hint2.Font = new Font("Microsoft YaHei UI", 8.5f, FontStyle.Regular, GraphicsUnit.Point);
            hint2.ForeColor = TextMuted;
            hint2.AutoSize = true;
            hint2.Location = Pt(30, 468);
            hint2.BackColor = WindowBg;
            Controls.Add(hint2);

            _messageLabel = new Label();
            _messageLabel.AutoSize = false;
            _messageLabel.Size = Sz(464, 24);
            _messageLabel.Location = Pt(30, 500);
            _messageLabel.TextAlign = ContentAlignment.MiddleLeft;
            _messageLabel.Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Regular, GraphicsUnit.Point);
            _messageLabel.ForeColor = TextMuted;
            _messageLabel.BackColor = WindowBg;
            _messageLabel.Text = "请先启动游戏，修改器会自动检测。";
            Controls.Add(_messageLabel);

            _detectButton = new Button();
            _detectButton.Text = "检测游戏程序";
            _detectButton.Location = Pt(30, 530);
            _detectButton.Size = Sz(146, 34);
            _detectButton.FlatStyle = FlatStyle.Flat;
            _detectButton.FlatAppearance.BorderColor = Accent;
            _detectButton.FlatAppearance.BorderSize = 1;
            _detectButton.BackColor = Color.FromArgb(22, 42, 42);
            _detectButton.ForeColor = Accent;
            _detectButton.Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Bold, GraphicsUnit.Point);
            _detectButton.Cursor = Cursors.Hand;
            _detectButton.Click += DetectButton_Click;
            Controls.Add(_detectButton);

            _allOffButton = new Button();
            _allOffButton.Text = "全部关闭";
            _allOffButton.Location = Pt(386, 530);
            _allOffButton.Size = Sz(106, 34);
            _allOffButton.FlatStyle = FlatStyle.Flat;
            _allOffButton.FlatAppearance.BorderColor = Color.FromArgb(66, 76, 92);
            _allOffButton.FlatAppearance.BorderSize = 1;
            _allOffButton.BackColor = Color.FromArgb(28, 32, 40);
            _allOffButton.ForeColor = TextMain;
            _allOffButton.Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Regular, GraphicsUnit.Point);
            _allOffButton.Cursor = Cursors.Hand;
            _allOffButton.Enabled = false;
            _allOffButton.Click += AllOffButton_Click;
            Controls.Add(_allOffButton);

            _keyDown = new bool[_features.Count];
            FormClosing += MainForm_FormClosing;
        }

        private void Timer_Tick(object sender, EventArgs e)
        {
            if (_busy) return;
            _busy = true;
            try
            {
                if (_memory.IsAttached)
                {
                    PollHotkeys();
                }
                else
                {
                    if (_connected) OnGameLost("游戏已退出。");
                    if ((DateTime.UtcNow - _lastConnectAttemptUtc).TotalMilliseconds >= 1000)
                    {
                        _lastConnectAttemptUtc = DateTime.UtcNow;
                        TryConnect();
                    }
                }
            }
            finally
            {
                _busy = false;
            }
        }

        private void TryConnect()
        {
            DetectResult result = GameDetector.Detect();
            _detectResult = result;
            Diag.Log("detect: state=" + result.State + " pid=" + result.ProcessId + " exe=" + result.ExeName +
                     " base=0x" + result.ModuleBase.ToString("X") + " detail=" + result.Detail);

            if (result.State == DetectionState.Found)
            {
                if (!_memory.TryAttach(result.ProcessId, result.ModuleBase, result.ExeName))
                {
                    DetectResult failed = new DetectResult();
                    failed.State = DetectionState.AccessDenied;
                    failed.ProcessId = result.ProcessId;
                    failed.ExeName = result.ExeName;
                    failed.ExePath = result.ExePath;
                    failed.ModuleBase = result.ModuleBase;
                    failed.Detail = _memory.LastError != null ? _memory.LastError : "无法打开游戏进程";
                    _detectResult = failed;
                    UpdateConnectionUi();
                    UpdateDetectionMessage(failed);
                    return;
                }

                _connected = true;
                _compatible = VerifyVersion();
                Diag.Log("version check result=" + _compatible);
                _lastDetectionMessageKey = null;
                UpdateConnectionUi();
                if (_compatible)
                {
                    SetMessage("已检测到游戏程序，修改器已激活。", false);
                }
                else
                {
                    SetMessage("已检测到游戏程序，但版本不受支持。仅支持 " + GameVersionText + "。", true);
                }
                return;
            }

            UpdateConnectionUi();
            UpdateDetectionMessage(result);
        }

        private void UpdateDetectionMessage(DetectResult result)
        {
            if (result == null) return;
            string key = result.State + "|" + result.ProcessId + "|" + result.ExeName + "|" + result.Detail;
            if (key == _lastDetectionMessageKey) return;
            _lastDetectionMessageKey = key;

            if (result.State == DetectionState.GameLoading)
            {
                SetMessage("检测到游戏程序，正在等待游戏加载…", false);
            }
            else if (result.State == DetectionState.AccessDenied)
            {
                SetMessage("检测到游戏程序，但无法访问。请以管理员身份运行修改器。", true);
            }
            else if (result.State == DetectionState.Error)
            {
                SetMessage("检测游戏程序时出错：" + result.Detail, true);
            }
            else
            {
                SetMessage("未检测到游戏程序，修改器等待中…", false);
            }
        }

        private bool VerifyVersion()
        {
            foreach (FeatureDef feature in _features)
            {
                foreach (PatchDef patch in feature.Patches)
                {
                    byte[] current = _memory.Read(patch.Rva, patch.Check.Length);
                    if (current == null || !Hex.Equal(current, patch.Check))
                    {
                        Diag.Log("version mismatch at 0x" + patch.Rva.ToString("X") + " read=" +
                                 (current == null ? "<failed>" : ToHex(current)) + " expected=" + ToHex(patch.Check));
                        return false;
                    }
                }
            }
            return true;
        }

        private static string ToHex(byte[] data)
        {
            if (data == null) return "<null>";
            char[] chars = new char[data.Length * 2];
            for (int i = 0; i < data.Length; i++)
            {
                string s = data[i].ToString("X2");
                chars[i * 2] = s[0];
                chars[i * 2 + 1] = s[1];
            }
            return new string(chars);
        }

        private void OnGameLost(string message)
        {
            foreach (FeatureDef feature in _features)
            {
                feature.IsOn = false;
            }
            _memory.Dispose();
            _connected = false;
            _compatible = false;
            _detectResult = null;
            _lastDetectionMessageKey = null;
            for (int i = 0; i < _rows.Length; i++) _rows[i].SetOn(false);
            UpdateConnectionUi();
            SetMessage(message, false);
        }

        private void UpdateConnectionUi()
        {
            for (int i = 0; i < _rows.Length; i++)
            {
                _rows[i].SetAvailable(_connected && _compatible);
                _rows[i].SetOn(_features[i].IsOn);
            }

            bool anyOn = false;
            for (int i = 0; i < _features.Count; i++) if (_features[i].IsOn) anyOn = true;
            _allOffButton.Enabled = _connected && _compatible && anyOn;

            if (_connected && _compatible)
            {
                _statusLabel.Text = "● 已连接";
                _statusLabel.ForeColor = Accent;
                _statusDetail.Text = (_memory.ExeName != null && _memory.ExeName != "" ? _memory.ExeName : "SNB.exe") +
                                     " · PID " + _memory.ProcessId;
            }
            else if (_connected)
            {
                _statusLabel.Text = "● 版本不匹配";
                _statusLabel.ForeColor = ErrorColor;
                _statusDetail.Text = "仅支持 " + GameVersionText;
            }
            else
            {
                DetectionState state = _detectResult == null ? DetectionState.NotFound : _detectResult.State;
                if (state == DetectionState.Found || state == DetectionState.GameLoading)
                {
                    _statusLabel.Text = "● 检测到游戏";
                    _statusLabel.ForeColor = Accent;
                    string exeName = (_detectResult != null && _detectResult.ExeName != "") ? _detectResult.ExeName : "SNB.exe";
                    _statusDetail.Text = exeName + " · " + (state == DetectionState.GameLoading ? "正在加载…" : "正在连接…");
                }
                else if (state == DetectionState.AccessDenied)
                {
                    _statusLabel.Text = "● 无法访问游戏";
                    _statusLabel.ForeColor = ErrorColor;
                    _statusDetail.Text = "请以管理员身份运行修改器";
                }
                else if (state == DetectionState.Error)
                {
                    _statusLabel.Text = "● 检测失败";
                    _statusLabel.ForeColor = ErrorColor;
                    _statusDetail.Text = "无法读取游戏进程信息";
                }
                else if (_detectResult == null)
                {
                    _statusLabel.Text = "● 正在检测游戏";
                    _statusLabel.ForeColor = TextMuted;
                    _statusDetail.Text = "请启动 SNB.exe";
                }
                else
                {
                    _statusLabel.Text = "● 未检测到游戏";
                    _statusLabel.ForeColor = TextMuted;
                    _statusDetail.Text = "请通过 Steam 启动 SNB.exe";
                }
            }
        }

        private void PollHotkeys()
        {
            for (int i = 0; i < _features.Count; i++)
            {
                if (_hotkeyRegistered != null && i < _hotkeyRegistered.Length && _hotkeyRegistered[i]) continue;
                bool down = (Native.GetAsyncKeyState(_features[i].VirtualKey) & 0x8000) != 0;
                if (down && !_keyDown[i])
                {
                    if (_compatible)
                    {
                        ToggleFeature(i);
                    }
                    else
                    {
                        SetMessage("游戏版本不受支持，无法修改。", true);
                    }
                }
                _keyDown[i] = down;
            }
        }

        private void ToggleFeature(int index)
        {
            if (_busy) return;
            _busy = true;
            try
            {
                if (!_connected || !_memory.IsAttached)
                {
                    SetMessage("请先启动游戏。", true);
                    return;
                }
                if (!_compatible)
                {
                    SetMessage("游戏版本不受支持，无法修改。", true);
                    return;
                }

                FeatureDef feature = _features[index];
                bool success;
                if (feature.IsOn)
                {
                    success = RestoreFeature(feature);
                }
                else
                {
                    success = ApplyFeature(feature);
                }
                _rows[index].SetOn(feature.IsOn);
                bool anyOn = false;
                for (int i = 0; i < _features.Count; i++) if (_features[i].IsOn) anyOn = true;
                _allOffButton.Enabled = anyOn;

                if (success)
                {
                    SetMessage((feature.IsOn ? "已开启：" : "已关闭：") + feature.Title, false);
                }
                Diag.Log("toggle " + feature.Title + " => " + (feature.IsOn ? "on" : "off") + " success=" + success);
            }
            finally
            {
                _busy = false;
            }
        }

        private bool ApplyFeature(FeatureDef feature)
        {
            foreach (PatchDef patch in feature.Patches)
            {
                byte[] current = _memory.Read(patch.Rva, patch.Check.Length);
                if (current == null || !Hex.Equal(current, patch.Check))
                {
                    SetMessage("开启失败：" + feature.Title + " 的内存特征不匹配。", true);
                    return false;
                }
            }

            int written = 0;
            foreach (PatchDef patch in feature.Patches)
            {
                if (!_memory.Write(patch.Rva, patch.Patched))
                {
                    for (int i = written - 1; i >= 0; i--)
                    {
                        PatchDef previous = feature.Patches[i];
                        _memory.Write(previous.Rva, previous.OriginalOverwritten());
                    }
                    SetMessage("开启失败：无法写入游戏内存（" + feature.Title + "）。", true);
                    return false;
                }
                written++;
            }

            feature.IsOn = true;
            Diag.Log("applied " + feature.Title);
            return true;
        }

        private bool RestoreFeature(FeatureDef feature)
        {
            bool ok = true;
            for (int i = feature.Patches.Length - 1; i >= 0; i--)
            {
                PatchDef patch = feature.Patches[i];
                if (!_memory.Write(patch.Rva, patch.OriginalOverwritten())) ok = false;
            }
            feature.IsOn = false;
            Diag.Log("restored " + feature.Title + " ok=" + ok);
            if (!ok) SetMessage("还原失败：无法写入游戏内存（" + feature.Title + "）。", true);
            return ok;
        }

        private void DetectButton_Click(object sender, EventArgs e)
        {
            if (_busy) return;
            _busy = true;
            try
            {
                string title = "检测游戏程序";
                if (_connected && _memory.IsAttached)
                {
                    string message = "已检测到游戏程序并连接。\n\n进程：" + (_memory.ExeName ?? "SNB.exe") + "\nPID：" + _memory.ProcessId;
                    if (_detectResult != null && !string.IsNullOrEmpty(_detectResult.ExePath))
                    {
                        message += "\n路径：" + _detectResult.ExePath;
                    }
                    message += _compatible
                        ? "\n版本：" + GameVersionText + "（校验通过）"
                        : "\n版本：不受支持（仅支持 " + GameVersionText + "）";
                    MessageBox.Show(this, message, title, MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }

                _lastConnectAttemptUtc = DateTime.UtcNow;
                TryConnect();

                string text;
                if (_connected && _compatible)
                {
                    text = "已检测到游戏程序并连接。\n\n进程：" + (_memory.ExeName ?? "SNB.exe") + "\nPID：" + _memory.ProcessId;
                    if (_detectResult != null && !string.IsNullOrEmpty(_detectResult.ExePath))
                    {
                        text += "\n路径：" + _detectResult.ExePath;
                    }
                    text += "\n版本：" + GameVersionText + "（校验通过）";
                }
                else if (_connected)
                {
                    text = "检测到游戏程序，但版本不受支持。\n\n进程：" + (_memory.ExeName ?? "SNB.exe") + "\nPID：" + _memory.ProcessId;
                    if (_detectResult != null && !string.IsNullOrEmpty(_detectResult.ExePath))
                    {
                        text += "\n路径：" + _detectResult.ExePath;
                    }
                    text += "\n仅支持：" + GameVersionText;
                }
                else if (_detectResult != null && _detectResult.State == DetectionState.GameLoading)
                {
                    text = "检测到游戏程序，但游戏尚未完全加载。\n\n进程：" + _detectResult.ExeName +
                           "\nPID：" + _detectResult.ProcessId + "\n请等待进入主菜单后重试。";
                }
                else if (_detectResult != null && _detectResult.State == DetectionState.AccessDenied)
                {
                    text = "检测到游戏程序，但无法访问游戏内存。\n\n进程：" + _detectResult.ExeName +
                           "\nPID：" + _detectResult.ProcessId +
                           "\n\n请右键修改器，选择“以管理员身份运行”。";
                }
                else if (_detectResult != null && _detectResult.State == DetectionState.Error)
                {
                    text = "检测游戏程序时出错：\n\n" + _detectResult.Detail;
                }
                else
                {
                    text = "未检测到《闪避刺客》游戏程序。\n\n请先通过 Steam 启动游戏，然后点击“检测游戏程序”。";
                }
                MessageBox.Show(this, text, title, MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            finally
            {
                _busy = false;
            }
        }

        private void AllOffButton_Click(object sender, EventArgs e)
        {
            if (_busy) return;
            _busy = true;
            try
            {
                bool anyRestored = false;
                for (int i = _features.Count - 1; i >= 0; i--)
                {
                    if (!_features[i].IsOn) continue;
                    if (RestoreFeature(_features[i])) anyRestored = true;
                    _rows[i].SetOn(false);
                }
                _allOffButton.Enabled = false;
                if (anyRestored) SetMessage("已还原全部修改。", false);
            }
            finally
            {
                _busy = false;
            }
        }

        private void SetMessage(string text, bool isError)
        {
            _messageLabel.Text = text;
            _messageLabel.ForeColor = isError ? ErrorColor : TextMuted;
        }

        private void MainForm_FormClosing(object sender, FormClosingEventArgs e)
        {
            _timer.Stop();
            try
            {
                if (_memory.IsAttached)
                {
                    for (int i = _features.Count - 1; i >= 0; i--)
                    {
                        if (_features[i].IsOn) RestoreFeature(_features[i]);
                    }
                }
            }
            catch { }
            _memory.Dispose();
        }
    }

    internal static class Program
    {
        private static void LogException(Exception exception)
        {
            try { Console.Error.WriteLine("SanabiTrainer exception: " + (exception == null ? "null" : exception.ToString())); }
            catch { }
            try
            {
                string path = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "trainer-error.log");
                File.AppendAllText(path, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " " + (exception == null ? "null" : exception.ToString()) + Environment.NewLine);
            }
            catch { }
        }

        [STAThread]
        private static void Main(string[] args)
        {
            for (int i = 0; i < args.Length; i++)
            {
                if (string.Equals(args[i], "--debug", StringComparison.OrdinalIgnoreCase)) Diag.Enabled = true;
            }
            Diag.Log("SanabiTrainer starting");
            bool created;
            using (Mutex mutex = new Mutex(true, "SANABI_Trainer_SingleInstance", out created))
            {
                if (!created)
                {
                    try { Console.Error.WriteLine("SanabiTrainer already running"); }
                    catch { }
                    MessageBox.Show("修改器已经在运行中。", "闪避刺客 SANABI 修改器", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
                Application.ThreadException += delegate(object sender, ThreadExceptionEventArgs e)
                {
                    LogException(e.Exception);
                };
                AppDomain.CurrentDomain.UnhandledException += delegate(object sender, UnhandledExceptionEventArgs e)
                {
                    LogException(e.ExceptionObject as Exception);
                };
                try
                {
                    Application.Run(new MainForm());
                }
                catch (Exception ex)
                {
                    LogException(ex);
                }
            }
        }
    }
}
