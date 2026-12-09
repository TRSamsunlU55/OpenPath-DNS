// OpenPath Background Service (dns.exe) — Standalone Native .NET x64 WinExe
// Runs silently in the background (visible in Task Manager as dns.exe, with a clean tray icon to stop cleanly).
// Implements: Keep-Alive Direct-IP DoH (1.1.1.1 / 8.8.8.8) + Local DNS (:53 IPv4/IPv6)
//           + Transparent TLS SNI Relay (:443 IPv4/IPv6) + Browser Smart Auto-Desync Proxy (:8085)
//           + Automatic Windows DNS & Proxy Save/Restore on Start/Exit/Shutdown.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

namespace OpenPathDns
{
    internal static class NativeWin
    {
        public const int INTERNET_OPTION_SETTINGS_CHANGED = 39;
        public const int INTERNET_OPTION_REFRESH = 37;

        [DllImport("wininet.dll", SetLastError = true)]
        public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

        public static void NotifyWinInet()
        {
            try
            {
                InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
                InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
            }
            catch { }
        }
    }

    // ---- Windows System Proxy Manager ----
    internal sealed class WindowsProxyManager
    {
        private const string RegPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        private bool _active;
        private int _savedEnable;
        private string _savedServer = "";
        private string _savedOverride = "";

        public void Enable(string host, int port)
        {
            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(RegPath, true))
                {
                    if (key == null) return;
                    if (!_active)
                    {
                        _savedEnable = Convert.ToInt32(key.GetValue("ProxyEnable", 0));
                        _savedServer = Convert.ToString(key.GetValue("ProxyServer", "")) ?? "";
                        _savedOverride = Convert.ToString(key.GetValue("ProxyOverride", "")) ?? "";
                    }
                    key.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
                    key.SetValue("ProxyServer", host + ":" + port, RegistryValueKind.String);
                    key.SetValue("ProxyOverride", "localhost;127.0.0.1;*.local;<local>", RegistryValueKind.String);
                }
                NativeWin.NotifyWinInet();
                _active = true;
            }
            catch { }
        }

        public void Restore()
        {
            if (!_active) return;
            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(RegPath, true))
                {
                    if (key != null)
                    {
                        int en = _savedEnable;
                        string srv = _savedServer;
                        if (srv.Contains("127.0.0.1:8085"))
                        {
                            en = 0;
                            srv = "";
                        }
                        key.SetValue("ProxyEnable", en, RegistryValueKind.DWord);
                        key.SetValue("ProxyServer", srv, RegistryValueKind.String);
                        if (!string.IsNullOrEmpty(_savedOverride))
                            key.SetValue("ProxyOverride", _savedOverride, RegistryValueKind.String);
                    }
                }
                NativeWin.NotifyWinInet();
            }
            catch { }
            _active = false;
        }

        public void ForceClear()
        {
            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(RegPath, true))
                {
                    if (key != null)
                    {
                        key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                        key.SetValue("ProxyServer", "", RegistryValueKind.String);
                    }
                }
                NativeWin.NotifyWinInet();
            }
            catch { }
            _active = false;
        }
    }

    // ---- Windows Adapter DNS Manager ----
    internal sealed class WindowsDnsManager
    {
        private bool _active;
        private string _adapter;
        private bool _wasDhcp = true;
        private List<string> _savedServers = new List<string>();

        private static string RunProcess(string file, string args, int timeoutMs = 6000)
        {
            try
            {
                var psi = new ProcessStartInfo(file, args)
                {
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                };
                using (var p = Process.Start(psi))
                {
                    string output = p.StandardOutput.ReadToEnd();
                    p.WaitForExit(timeoutMs);
                    return output.Trim();
                }
            }
            catch { return ""; }
        }

        private string DetectPrimaryAdapter()
        {
            string ps = "$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1; if ($r) { (Get-NetAdapter -InterfaceIndex $r.InterfaceIndex -ErrorAction SilentlyContinue).Name }";
            string name = RunProcess("powershell", "-NoProfile -ExecutionPolicy Bypass -Command \"" + ps + "\"");
            if (!string.IsNullOrWhiteSpace(name)) return name;

            string ps2 = "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'VirtualBox|VMware|Loopback|Hyper-V' } | Select-Object -First 1 -ExpandProperty Name";
            return RunProcess("powershell", "-NoProfile -ExecutionPolicy Bypass -Command \"" + ps2 + "\"");
        }

        private void ReadCurrentDns(string adapter)
        {
            string safe = adapter.Replace("'", "''");
            string ps = "$c = Get-DnsClientServerAddress -InterfaceAlias '" + safe + "' -AddressFamily IPv4 -ErrorAction SilentlyContinue; if ($c -and $c.ServerAddresses) { ($c.ServerAddresses -join ',') }";
            string raw = RunProcess("powershell", "-NoProfile -ExecutionPolicy Bypass -Command \"" + ps + "\"");
            string netshOut = RunProcess("netsh", "interface ipv4 show dnsservers \"" + adapter + "\"");
            _wasDhcp = netshOut.IndexOf("DHCP", StringComparison.OrdinalIgnoreCase) >= 0;
            _savedServers = raw.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(s => s.Trim())
                .Where(s => s.Length > 0 && s != "127.0.0.1")
                .ToList();
        }

        public static void FlushDns()
        {
            RunProcess("ipconfig", "/flushdns", 4000);
        }

        public bool Enable()
        {
            string adapter = DetectPrimaryAdapter();
            if (string.IsNullOrWhiteSpace(adapter)) return false;
            if (!_active)
            {
                _adapter = adapter;
                ReadCurrentDns(adapter);
            }
            RunProcess("netsh", "interface ipv4 set dnsservers name=\"" + adapter + "\" source=static address=127.0.0.1 validate=no");
            _active = true;
            FlushDns();
            return true;
        }

        public void Restore()
        {
            if (!_active || string.IsNullOrWhiteSpace(_adapter)) return;
            try
            {
                if (_wasDhcp || _savedServers.Count == 0)
                {
                    RunProcess("netsh", "interface ipv4 set dnsservers name=\"" + _adapter + "\" source=dhcp");
                }
                else
                {
                    RunProcess("netsh", "interface ipv4 set dnsservers name=\"" + _adapter + "\" source=static address=" + _savedServers[0] + " validate=no");
                    for (int i = 1; i < _savedServers.Count; i++)
                    {
                        RunProcess("netsh", "interface ipv4 add dnsservers name=\"" + _adapter + "\" address=" + _savedServers[i] + " index=" + (i + 1) + " validate=no");
                    }
                }
                FlushDns();
            }
            catch { }
            _active = false;
        }

        public void ForceDhcp()
        {
            string adapter = string.IsNullOrWhiteSpace(_adapter) ? DetectPrimaryAdapter() : _adapter;
            if (!string.IsNullOrWhiteSpace(adapter))
            {
                RunProcess("netsh", "interface ipv4 set dnsservers name=\"" + adapter + "\" source=dhcp");
                FlushDns();
            }
            _active = false;
        }
    }

    // ---- Keep-Alive Direct-IP DoH Resolver (1.1.1.1 / 8.8.8.8) ----
    internal sealed class DoHResolver
    {
        private static readonly Regex AnswerARegex = new Regex(
            "\"type\"\\s*:\\s*1\\b[^\\}]*?\"data\"\\s*:\\s*\"(\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})\"",
            RegexOptions.Compiled | RegexOptions.Singleline);
        private static readonly Regex AnswerARegexRev = new Regex(
            "\"data\"\\s*:\\s*\"(\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})\"[^\\}]*?\"type\"\\s*:\\s*1\\b",
            RegexOptions.Compiled | RegexOptions.Singleline);

        private readonly ConcurrentDictionary<string, Tuple<string, long>> _cache =
            new ConcurrentDictionary<string, Tuple<string, long>>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, Task<string>> _inflight =
            new ConcurrentDictionary<string, Task<string>>(StringComparer.OrdinalIgnoreCase);

        public async Task<string> ResolveAsync(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return "";
            string clean = host.Trim().Trim('[', ']').ToLowerInvariant();
            IPAddress parsed;
            if (clean == "localhost" || IPAddress.TryParse(clean, out parsed))
                return clean;

            long now = DateTime.UtcNow.Ticks;
            Tuple<string, long> cached;
            if (_cache.TryGetValue(clean, out cached) && cached.Item2 > now)
                return cached.Item1;

            var task = _inflight.GetOrAdd(clean, h => ResolveCoreAsync(h));
            try
            {
                return await task.ConfigureAwait(false);
            }
            finally
            {
                Task<string> _;
                _inflight.TryRemove(clean, out _);
            }
        }

        private async Task<string> ResolveCoreAsync(string host)
        {
            string ip = await QueryEndpointAsync("https://1.1.1.1/dns-query?name=" + Uri.EscapeDataString(host) + "&type=A").ConfigureAwait(false);
            if (string.IsNullOrEmpty(ip))
                ip = await QueryEndpointAsync("https://8.8.8.8/resolve?name=" + Uri.EscapeDataString(host) + "&type=A").ConfigureAwait(false);

            if (!string.IsNullOrEmpty(ip))
            {
                _cache[host] = Tuple.Create(ip, DateTime.UtcNow.AddMinutes(5).Ticks);
                return ip;
            }
            return "";
        }

        private static async Task<string> QueryEndpointAsync(string url)
        {
            try
            {
                var req = (HttpWebRequest)WebRequest.Create(url);
                req.Method = "GET";
                req.Proxy = null; // Bypass system proxy strictly!
                req.Accept = "application/dns-json";
                req.UserAgent = "OpenPath/3.0";
                req.KeepAlive = true;
                req.Timeout = 3500;
                req.ReadWriteTimeout = 3500;

                using (var resp = (HttpWebResponse)await req.GetResponseAsync().ConfigureAwait(false))
                using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                {
                    string body = await sr.ReadToEndAsync().ConfigureAwait(false);
                    var m = AnswerARegex.Match(body);
                    if (m.Success) return m.Groups[1].Value;
                    m = AnswerARegexRev.Match(body);
                    if (m.Success) return m.Groups[1].Value;
                }
            }
            catch { }
            return "";
        }
    }

    // ---- TLS SNI Parser + Smart Auto-Race (Plain vs MSG_OOB) Engine ----
    internal sealed class OpenPathEngine
    {
        private readonly DoHResolver _doh = new DoHResolver();
        private readonly ConcurrentDictionary<string, Tuple<string, long>> _strategyCache =
            new ConcurrentDictionary<string, Tuple<string, long>>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _interceptSuffixes;
        private readonly CancellationTokenSource _cts = new CancellationTokenSource();

        private readonly List<UdpClient> _dnsListeners = new List<UdpClient>();
        private readonly List<TcpListener> _tcpListeners = new List<TcpListener>();

        public long TotalRequests;
        public long OobCount;

        private static readonly string[] DefaultDomains =
        {
            "roblox.com",
            "discord.com",
            "discord.gg",
            "discordapp.com",
            "discordapp.net",
            "discordcdn.com",
            "wattpad.com",
            "pastebin.com",
            "imgur.com"
        };

        public OpenPathEngine()
        {
            _interceptSuffixes = new HashSet<string>(DefaultDomains, StringComparer.OrdinalIgnoreCase);
            LoadExtraDomains();
        }

        private void LoadExtraDomains()
        {
            try
            {
                string path = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "domains.txt");
                if (!File.Exists(path)) return;
                foreach (string raw in File.ReadAllLines(path))
                {
                    string d = raw.Trim().ToLowerInvariant().TrimStart('*', '.');
                    if (d.Length > 0 && !d.StartsWith("#")) _interceptSuffixes.Add(d);
                }
            }
            catch { }
        }

        public void Start(int proxyPort = 8085, bool startSystemRelay = true)
        {
            // 1. Browser HTTP/HTTPS CONNECT Proxy (127.0.0.1:8085)
            StartTcpListener(IPAddress.Loopback, proxyPort, HandleHttpProxyAsync);

            if (startSystemRelay)
            {
                // 2. Local DNS Server (127.0.0.1:53 and ::1:53)
                TryStartDns(new IPEndPoint(IPAddress.Loopback, 53));
                TryStartDns(new IPEndPoint(IPAddress.IPv6Loopback, 53));

                // 3. Transparent TLS SNI Relay (127.0.0.1:443 and ::1:443)
                TryStartTcpListener(IPAddress.Loopback, 443, HandleTransparentTlsAsync);
                TryStartTcpListener(IPAddress.IPv6Loopback, 443, HandleTransparentTlsAsync);
            }
        }

        public void Stop()
        {
            try { _cts.Cancel(); } catch { }
            foreach (var u in _dnsListeners) { try { u.Close(); } catch { } }
            foreach (var t in _tcpListeners) { try { t.Stop(); } catch { } }
            _dnsListeners.Clear();
            _tcpListeners.Clear();
        }

        private void TryStartDns(IPEndPoint ep)
        {
            try
            {
                var udp = new UdpClient(ep);
                _dnsListeners.Add(udp);
                Task.Run(() => DnsAcceptLoopAsync(udp, _cts.Token));
            }
            catch { }
        }

        private void StartTcpListener(IPAddress ip, int port, Func<TcpClient, Task> handler)
        {
            var listener = new TcpListener(ip, port);
            listener.Start(256);
            _tcpListeners.Add(listener);
            Task.Run(() => TcpAcceptLoopAsync(listener, handler, _cts.Token));
        }

        private void TryStartTcpListener(IPAddress ip, int port, Func<TcpClient, Task> handler)
        {
            try { StartTcpListener(ip, port, handler); } catch { }
        }

        private async Task TcpAcceptLoopAsync(TcpListener listener, Func<TcpClient, Task> handler, CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
                    client.NoDelay = true;
                    var _ = Task.Run(() => handler(client));
                }
                catch { if (ct.IsCancellationRequested) break; }
            }
        }

        // ---- Local RFC 1035 DNS Server ----
        private bool ShouldIntercept(string qname)
        {
            foreach (string suf in _interceptSuffixes)
            {
                if (qname.Equals(suf, StringComparison.OrdinalIgnoreCase) ||
                    qname.EndsWith("." + suf, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        private async Task DnsAcceptLoopAsync(UdpClient udp, CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    var res = await udp.ReceiveAsync().ConfigureAwait(false);
                    var _ = Task.Run(() => HandleDnsPacketAsync(udp, res.Buffer, res.RemoteEndPoint));
                }
                catch { if (ct.IsCancellationRequested) break; }
            }
        }

        private async Task HandleDnsPacketAsync(UdpClient udp, byte[] req, IPEndPoint remote)
        {
            try
            {
                if (req.Length < 12) return;
                int qdcount = (req[4] << 8) | req[5];
                if (qdcount < 1) return;

                var labels = new List<string>();
                int pos = 12;
                while (pos < req.Length)
                {
                    int len = req[pos++];
                    if (len == 0) break;
                    if ((len & 0xC0) != 0 || pos + len > req.Length) return;
                    labels.Add(Encoding.ASCII.GetString(req, pos, len));
                    pos += len;
                }
                if (pos + 4 > req.Length) return;
                int qtype = (req[pos] << 8) | req[pos + 1];
                int qEnd = pos + 4;
                string qname = string.Join(".", labels).ToLowerInvariant();

                string answerIp = null;
                int ttl = 60;
                if (ShouldIntercept(qname))
                {
                    if (qtype == 1) { answerIp = "127.0.0.1"; ttl = 30; }
                }
                else if (qtype == 1)
                {
                    string resolved = await _doh.ResolveAsync(qname).ConfigureAwait(false);
                    IPAddress ipObj;
                    if (!string.IsNullOrEmpty(resolved) && IPAddress.TryParse(resolved, out ipObj) && ipObj.AddressFamily == AddressFamily.InterNetwork)
                    {
                        answerIp = resolved;
                        ttl = 120;
                    }
                }

                byte[] resp = BuildDnsResponse(req, qEnd, answerIp, ttl);
                await udp.SendAsync(resp, resp.Length, remote).ConfigureAwait(false);
            }
            catch { }
        }

        private static byte[] BuildDnsResponse(byte[] req, int qEnd, string ipv4, int ttl)
        {
            int qLen = qEnd - 12;
            bool hasAns = !string.IsNullOrEmpty(ipv4);
            byte[] resp = new byte[12 + qLen + (hasAns ? 16 : 0)];
            resp[0] = req[0];
            resp[1] = req[1];
            ushort reqFlags = (ushort)((req[2] << 8) | req[3]);
            ushort respFlags = (ushort)(0x8080 | (reqFlags & 0x0100));
            resp[2] = (byte)(respFlags >> 8);
            resp[3] = (byte)(respFlags & 0xFF);
            resp[4] = 0; resp[5] = 1; // QDCOUNT = 1
            resp[6] = 0; resp[7] = (byte)(hasAns ? 1 : 0); // ANCOUNT
            Buffer.BlockCopy(req, 12, resp, 12, qLen);

            if (hasAns)
            {
                int o = 12 + qLen;
                resp[o++] = 0xC0; resp[o++] = 0x0C; // Pointer to QNAME
                resp[o++] = 0x00; resp[o++] = 0x01; // TYPE A
                resp[o++] = 0x00; resp[o++] = 0x01; // CLASS IN
                resp[o++] = (byte)((ttl >> 24) & 0xFF);
                resp[o++] = (byte)((ttl >> 16) & 0xFF);
                resp[o++] = (byte)((ttl >> 8) & 0xFF);
                resp[o++] = (byte)(ttl & 0xFF);
                resp[o++] = 0x00; resp[o++] = 0x04; // RDLENGTH 4
                byte[] ipBytes = IPAddress.Parse(ipv4).GetAddressBytes();
                Buffer.BlockCopy(ipBytes, 0, resp, o, 4);
            }
            return resp;
        }

        // ---- TLS SNI Extraction ----
        public static Tuple<int, int> FindSniSpan(byte[] data, int len)
        {
            if (len < 45 || data[0] != 0x16 || data[1] != 0x03 || data[5] != 0x01) return null;
            int pos = 5 + 4 + 2 + 32;
            if (pos >= len) return null;
            pos += 1 + data[pos];
            if (pos + 2 > len) return null;
            pos += 2 + ((data[pos] << 8) | data[pos + 1]);
            if (pos + 1 > len) return null;
            pos += 1 + data[pos];
            if (pos + 2 > len) return null;
            int extTotal = (data[pos] << 8) | data[pos + 1];
            pos += 2;
            int extEnd = Math.Min(len, pos + extTotal);
            while (pos + 4 <= extEnd)
            {
                int extType = (data[pos] << 8) | data[pos + 1];
                int extLen = (data[pos + 2] << 8) | data[pos + 3];
                pos += 4;
                if (extType == 0x0000 && pos + 5 <= extEnd)
                {
                    int nameLen = (data[pos + 3] << 8) | data[pos + 4];
                    int s = pos + 5;
                    int e = Math.Min(extEnd, s + nameLen);
                    if (e > s) return Tuple.Create(s, e);
                }
                pos += extLen;
            }
            return null;
        }

        private static string ExtractSni(byte[] data, int len)
        {
            var span = FindSniSpan(data, len);
            if (span == null) return null;
            return Encoding.ASCII.GetString(data, span.Item1, span.Item2 - span.Item1).Trim().ToLowerInvariant();
        }

        // ---- Socket Connect + OOB/Plain Smart Race ----
        private static Socket ConnectAndSendSync(string ip, int port, byte[] pkt, int pktLen, string mode, bool waitFirstReply, out byte[] firstReply)
        {
            firstReply = null;
            var ipAddr = IPAddress.Parse(ip);
            var sock = new Socket(ipAddr.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            sock.NoDelay = true;
            sock.ReceiveTimeout = 2800;
            sock.SendTimeout = 4000;
            try
            {
                var ar = sock.BeginConnect(ipAddr, port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(3200, false))
                    throw new TimeoutException("Connect timeout");
                sock.EndConnect(ar);

                if (mode == "plain" || pktLen <= 4)
                {
                    SendAll(sock, pkt, 0, pktLen);
                }
                else if (mode == "oob_sni")
                {
                    var span = FindSniSpan(pkt, pktLen);
                    int cut = span != null ? (span.Item1 + span.Item2) / 2 : Math.Min(pktLen - 1, 24);
                    byte[] part1 = new byte[cut + 1];
                    Buffer.BlockCopy(pkt, 0, part1, 0, cut);
                    part1[cut] = (byte)'a';
                    sock.Send(part1, 0, part1.Length, SocketFlags.OutOfBand);
                    Thread.Sleep(2);
                    SendAll(sock, pkt, cut, pktLen - cut);
                }
                else // oob_pos1
                {
                    byte[] head = { pkt[0], (byte)'a' };
                    sock.Send(head, 0, 2, SocketFlags.OutOfBand);
                    Thread.Sleep(2);
                    SendAll(sock, pkt, 1, pktLen - 1);
                }

                if (waitFirstReply)
                {
                    byte[] buf = new byte[16384];
                    int r = sock.Receive(buf);
                    if (r <= 0) throw new IOException("Empty reply");
                    firstReply = new byte[r];
                    Buffer.BlockCopy(buf, 0, firstReply, 0, r);
                }

                sock.ReceiveTimeout = 0;
                sock.SendTimeout = 0;
                return sock;
            }
            catch
            {
                try { sock.Close(); } catch { }
                throw;
            }
        }

        private static void SendAll(Socket sock, byte[] buf, int offset, int count)
        {
            int sent = 0;
            while (sent < count)
            {
                int n = sock.Send(buf, offset + sent, count - sent, SocketFlags.None);
                if (n <= 0) throw new IOException("Socket closed");
                sent += n;
            }
        }

        private async Task<Tuple<Socket, byte[], string>> EstablishSmartTlsAsync(string host, string ip, int port, byte[] pkt, int pktLen)
        {
            long now = DateTime.UtcNow.Ticks;
            Tuple<string, long> cached;
            if (_strategyCache.TryGetValue(host, out cached) && cached.Item2 > now)
            {
                string mode = cached.Item1;
                byte[] reply = null;
                var sock = await Task.Run(() => ConnectAndSendSync(ip, port, pkt, pktLen, mode, false, out reply)).ConfigureAwait(false);
                if (mode != "plain") Interlocked.Increment(ref OobCount);
                return Tuple.Create(sock, (byte[])null, mode);
            }

            // Happy-Eyeballs race: plain vs oob_pos1 simultaneously
            var tPlain = Task.Run(() =>
            {
                byte[] rep;
                var s = ConnectAndSendSync(ip, port, pkt, pktLen, "plain", true, out rep);
                return Tuple.Create(s, rep, "plain");
            });
            var tOob = Task.Run(() =>
            {
                byte[] rep;
                var s = ConnectAndSendSync(ip, port, pkt, pktLen, "oob_pos1", true, out rep);
                return Tuple.Create(s, rep, "oob_pos1");
            });

            var pending = new List<Task<Tuple<Socket, byte[], string>>> { tPlain, tOob };
            Tuple<Socket, byte[], string> winner = null;

            while (pending.Count > 0 && winner == null)
            {
                var done = await Task.WhenAny(pending).ConfigureAwait(false);
                pending.Remove(done);
                if (done.Status == TaskStatus.RanToCompletion)
                {
                    winner = done.Result;
                }
            }

            // Clean up losing task socket whenever it completes
            foreach (var loser in pending)
            {
                var _ = loser.ContinueWith(t =>
                {
                    if (t.Status == TaskStatus.RanToCompletion)
                    {
                        try { t.Result.Item1.Close(); } catch { }
                    }
                });
            }

            if (winner != null)
            {
                _strategyCache[host] = Tuple.Create(winner.Item3, DateTime.UtcNow.AddMinutes(30).Ticks);
                if (winner.Item3 != "plain") Interlocked.Increment(ref OobCount);
                return winner;
            }

            // Fallback: oob_sni
            byte[] fallbackRep = null;
            var fbSock = await Task.Run(() => ConnectAndSendSync(ip, port, pkt, pktLen, "oob_sni", true, out fallbackRep)).ConfigureAwait(false);
            _strategyCache[host] = Tuple.Create("oob_sni", DateTime.UtcNow.AddMinutes(30).Ticks);
            Interlocked.Increment(ref OobCount);
            return Tuple.Create(fbSock, fallbackRep, "oob_sni");
        }

        private static async Task RelayBidirectionalAsync(Stream clientStream, Socket remoteSock)
        {
            using (var remoteStream = new NetworkStream(remoteSock, true))
            {
                var up = CopyStreamAsync(clientStream, remoteStream);
                var down = CopyStreamAsync(remoteStream, clientStream);
                await Task.WhenAny(up, down).ConfigureAwait(false);
                try { remoteSock.Shutdown(SocketShutdown.Both); } catch { }
                try { await Task.WhenAll(up, down).ConfigureAwait(false); } catch { }
            }
        }

        private static async Task CopyStreamAsync(Stream src, Stream dst)
        {
            byte[] buf = new byte[65536];
            try
            {
                while (true)
                {
                    int n = await src.ReadAsync(buf, 0, buf.Length).ConfigureAwait(false);
                    if (n <= 0) break;
                    await dst.WriteAsync(buf, 0, n).ConfigureAwait(false);
                }
            }
            catch { }
        }

        // ---- Transparent TLS SNI Relay Handler (:443) ----
        private async Task HandleTransparentTlsAsync(TcpClient client)
        {
            Interlocked.Increment(ref TotalRequests);
            using (client)
            {
                try
                {
                    var cs = client.GetStream();
                    byte[] firstPkt = new byte[16384];
                    int read = await cs.ReadAsync(firstPkt, 0, firstPkt.Length).ConfigureAwait(false);
                    if (read <= 5 || firstPkt[0] != 0x16) return;

                    string host = ExtractSni(firstPkt, read);
                    if (string.IsNullOrEmpty(host)) return;

                    string ip = await _doh.ResolveAsync(host).ConfigureAwait(false);
                    if (string.IsNullOrEmpty(ip) || ip == "127.0.0.1") return;

                    var res = await EstablishSmartTlsAsync(host, ip, 443, firstPkt, read).ConfigureAwait(false);
                    if (res.Item2 != null && res.Item2.Length > 0)
                        await cs.WriteAsync(res.Item2, 0, res.Item2.Length).ConfigureAwait(false);

                    await RelayBidirectionalAsync(cs, res.Item1).ConfigureAwait(false);
                }
                catch { }
            }
        }

        // ---- Browser HTTP/HTTPS CONNECT Proxy Handler (:8085) ----
        private async Task HandleHttpProxyAsync(TcpClient client)
        {
            Interlocked.Increment(ref TotalRequests);
            using (client)
            {
                try
                {
                    var cs = client.GetStream();
                    byte[] headBuf = new byte[8192];
                    int total = 0;
                    int hdrEnd = -1;
                    while (total < headBuf.Length)
                    {
                        int n = await cs.ReadAsync(headBuf, total, headBuf.Length - total).ConfigureAwait(false);
                        if (n <= 0) return;
                        total += n;
                        hdrEnd = FindHeaderEnd(headBuf, total);
                        if (hdrEnd >= 0) break;
                    }
                    if (hdrEnd < 0) return;

                    string headerStr = Encoding.ASCII.GetString(headBuf, 0, hdrEnd);
                    string[] lines = headerStr.Split(new[] { "\r\n" }, StringSplitOptions.None);
                    if (lines.Length == 0) return;
                    string[] parts = lines[0].Split(' ');
                    if (parts.Length < 3) return;
                    string method = parts[0].ToUpperInvariant();
                    string target = parts[1];

                    if (method == "CONNECT")
                    {
                        string host;
                        int port;
                        ParseHostPort(target, 443, out host, out port);
                        string ip = await _doh.ResolveAsync(host).ConfigureAwait(false);
                        if (string.IsNullOrEmpty(ip)) return;

                        byte[] ok = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                        await cs.WriteAsync(ok, 0, ok.Length).ConfigureAwait(false);

                        byte[] firstPkt = new byte[16384];
                        int read = await cs.ReadAsync(firstPkt, 0, firstPkt.Length).ConfigureAwait(false);
                        if (read <= 0) return;

                        if (firstPkt[0] == 0x16)
                        {
                            var res = await EstablishSmartTlsAsync(host.ToLowerInvariant(), ip, port, firstPkt, read).ConfigureAwait(false);
                            if (res.Item2 != null && res.Item2.Length > 0)
                                await cs.WriteAsync(res.Item2, 0, res.Item2.Length).ConfigureAwait(false);
                            await RelayBidirectionalAsync(cs, res.Item1).ConfigureAwait(false);
                        }
                        else
                        {
                            byte[] _;
                            var sock = await Task.Run(() => ConnectAndSendSync(ip, port, firstPkt, read, "plain", false, out _)).ConfigureAwait(false);
                            await RelayBidirectionalAsync(cs, sock).ConfigureAwait(false);
                        }
                    }
                    else
                    {
                        Uri uri;
                        string host = "";
                        int port = 80;
                        string relPath = target;
                        if (Uri.TryCreate(target, UriKind.Absolute, out uri))
                        {
                            host = uri.Host;
                            port = uri.Port;
                            relPath = uri.PathAndQuery;
                        }
                        var sb = new StringBuilder();
                        sb.Append(method).Append(' ').Append(relPath).Append(' ').Append(parts[2]).Append("\r\n");
                        for (int i = 1; i < lines.Length; i++)
                        {
                            if (string.IsNullOrEmpty(lines[i])) continue;
                            if (lines[i].StartsWith("Proxy-Connection:", StringComparison.OrdinalIgnoreCase)) continue;
                            if (string.IsNullOrEmpty(host) && lines[i].StartsWith("Host:", StringComparison.OrdinalIgnoreCase))
                                ParseHostPort(lines[i].Substring(5).Trim(), 80, out host, out port);
                            sb.Append(lines[i]).Append("\r\n");
                        }
                        sb.Append("\r\n");
                        if (string.IsNullOrEmpty(host)) return;

                        string ip = await _doh.ResolveAsync(host).ConfigureAwait(false);
                        if (string.IsNullOrEmpty(ip)) return;

                        byte[] rebuilt = Encoding.ASCII.GetBytes(sb.ToString());
                        byte[] _;
                        var sock = await Task.Run(() => ConnectAndSendSync(ip, port, rebuilt, rebuilt.Length, "plain", false, out _)).ConfigureAwait(false);
                        int bodyLeft = total - hdrEnd;
                        if (bodyLeft > 0) SendAll(sock, headBuf, hdrEnd, bodyLeft);
                        await RelayBidirectionalAsync(cs, sock).ConfigureAwait(false);
                    }
                }
                catch { }
            }
        }

        private static int FindHeaderEnd(byte[] buf, int len)
        {
            for (int i = 3; i < len; i++)
            {
                if (buf[i - 3] == 13 && buf[i - 2] == 10 && buf[i - 1] == 13 && buf[i] == 10)
                    return i + 1;
            }
            return -1;
        }

        private static void ParseHostPort(string target, int defaultPort, out string host, out int port)
        {
            target = target.Trim();
            int idx = target.LastIndexOf(':');
            if (idx > 0 && int.TryParse(target.Substring(idx + 1), out port))
            {
                host = target.Substring(0, idx).Trim('[', ']');
            }
            else
            {
                host = target.Trim('[', ']');
                port = defaultPort;
            }
        }
    }

    // ---- Background Tray Application Context (Zero Visible Window, Visible as dns.exe in Task Manager) ----
    internal sealed class BackgroundTrayApp : ApplicationContext
    {
        private readonly OpenPathEngine _engine;
        private readonly WindowsProxyManager _proxyMgr;
        private readonly WindowsDnsManager _dnsMgr;
        private readonly NotifyIcon _tray;
        private bool _cleanedUp;

        public BackgroundTrayApp()
        {
            _engine = new OpenPathEngine();
            _proxyMgr = new WindowsProxyManager();
            _dnsMgr = new WindowsDnsManager();

            _engine.Start(8085, true);
            _proxyMgr.Enable("127.0.0.1", 8085);
            _dnsMgr.Enable();

            var menu = new ContextMenuStrip();
            var statusItem = new ToolStripMenuItem("OpenPath DNS — Arka Planda Aktif") { Enabled = false };
            var resetItem = new ToolStripMenuItem("Ağ & Proxy Sıfırla ve Çık", null, (s, e) => Shutdown(true));
            var exitItem = new ToolStripMenuItem("Durdur ve Çık", null, (s, e) => Shutdown(false));
            menu.Items.Add(statusItem);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(exitItem);
            menu.Items.Add(resetItem);

            _tray = new NotifyIcon
            {
                Icon = CreateGreenDotIcon(),
                Text = "OpenPath DNS (Aktif — Arka Plan)",
                ContextMenuStrip = menu,
                Visible = true
            };

            SystemEvents.SessionEnding += (s, e) => Cleanup(false);
            Application.ApplicationExit += (s, e) => Cleanup(false);
        }

        private static Icon CreateGreenDotIcon()
        {
            var bmp = new Bitmap(16, 16);
            using (var g = Graphics.FromImage(bmp))
            {
                g.Clear(Color.Transparent);
                using (var bg = new SolidBrush(Color.FromArgb(10, 38, 28)))
                    g.FillEllipse(bg, 0, 0, 15, 15);
                using (var dot = new SolidBrush(Color.FromArgb(16, 185, 129)))
                    g.FillEllipse(dot, 3, 3, 9, 9);
            }
            return Icon.FromHandle(bmp.GetHicon());
        }

        private void Cleanup(bool forceReset)
        {
            if (_cleanedUp) return;
            _cleanedUp = true;
            try { _tray.Visible = false; _tray.Dispose(); } catch { }
            try
            {
                if (forceReset) { _dnsMgr.ForceDhcp(); _proxyMgr.ForceClear(); }
                else { _dnsMgr.Restore(); _proxyMgr.Restore(); }
            }
            catch { }
            try { _engine.Stop(); } catch { }
        }

        private void Shutdown(bool forceReset)
        {
            Cleanup(forceReset);
            ExitThread();
        }
    }

    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072 | (SecurityProtocolType)12288;
            ServicePointManager.DefaultConnectionLimit = 64;

            if (args.Length > 0 && args[0].Equals("--reset", StringComparison.OrdinalIgnoreCase))
            {
                new WindowsDnsManager().ForceDhcp();
                new WindowsProxyManager().ForceClear();
                return 0;
            }

            if (args.Length > 0 && args[0].Equals("--self-test", StringComparison.OrdinalIgnoreCase))
            {
                return RunSelfTest();
            }

            bool createdNew;
            using (var mutex = new Mutex(true, @"Global\OpenPathDnsBgServiceMutex", out createdNew))
            {
                if (!createdNew)
                {
                    return 0;
                }
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new BackgroundTrayApp());
            }
            return 0;
        }

        private static int RunSelfTest()
        {
            var eng = new OpenPathEngine();
            eng.Start(18095, false);
            try
            {
                string[] urls = { "https://www.roblox.com/", "https://clientsettingscdn.roblox.com/v2/client-version/WindowsPlayer", "https://discord.com/", "https://static.rbxcdn.com/" };
                var proxy = new WebProxy("http://127.0.0.1:18095");
                var lines = new List<string>();
                foreach (string u in urls)
                {
                    try
                    {
                        var r = (HttpWebRequest)WebRequest.Create(u);
                        r.Proxy = proxy;
                        r.Timeout = 6000;
                        r.UserAgent = "Mozilla/5.0";
                        using (var resp = (HttpWebResponse)r.GetResponse())
                            lines.Add("OK " + (int)resp.StatusCode + " " + u);
                    }
                    catch (WebException ex)
                    {
                        var hr = ex.Response as HttpWebResponse;
                        if (hr != null) lines.Add("OK " + (int)hr.StatusCode + " " + u);
                        else lines.Add("FAIL " + ex.Message + " " + u);
                    }
                }
                File.WriteAllLines(Path.Combine(Path.GetTempPath(), "openpath_dns_selftest.txt"), lines);
            }
            finally
            {
                eng.Stop();
            }
            return 0;
        }
    }
}
