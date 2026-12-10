<#PSScriptInfo
.VERSION 1.0.0.0
.GUID b6f0c2d4-7a1e-4c93-9a55-2d8e1b3f6c07
.AUTHOR Alawnely
.COMPANYNAME
.COPYRIGHT
.TAGS traceroute,tracert,icmp,tcp,hybrid-tcp,geoip,mmdbinspect,ipinfo,ipv4,ipv6,winforms
.LICENSEURI
.PROJECTURI https://github.com/Alawnely/fast-traceroute
.ICONURI
.EXTERNALMODULEDEPENDENCIES
.REQUIREDSCRIPTS
.EXTERNALSCRIPTDEPENDENCIES
.RELEASENOTES Inspired by CountryTraceRoute by Nir Sofer (NirSoft). Requires PowerShell 3.0 on .NET 4.0. Optional mmdbinspect >= 2.0.0 with an IPinfo MMDB (ipinfo_lite.mmdb) for GeoIP/ASN. Hybrid TCP mode needs no admin rights or capture driver. GUI reads recent hosts from CountryTraceRoute.cfg without writing to it.
.PRIVATEDATA
#>

#Requires -Version 3.0

<#
.SYNOPSIS
Fast parallel traceroute with a CLI and a WinForms GUI, using ICMP or hybrid TCP probes.

.DESCRIPTION
Fires one probe per TTL in a single burst and collects replies asynchronously against a
shared deadline, instead of waiting hop by hop like tracert. ICMP mode uses IcmpSendEcho2 /
Icmp6SendEcho2, so intermediate routers' TTL-expired replies carry both address and RTT.
Hybrid TCP mode probes a TCP port with connect-based sockets and fills the intermediate hops
with ICMP; it needs no admin rights and no packet-capture driver. Both IPv4 and IPv6 are
supported. Reverse DNS is resolved in parallel, and GeoIP/ASN enrichment is available through
an optional mmdbinspect (>= 2.0.0) dependency using an IPinfo MMDB such as ipinfo_lite.mmdb.
Running with no parameters opens the GUI, whose recent-host suggestions are read from
CountryTraceRoute.cfg and never written back.
#>
[CmdletBinding(DefaultParameterSetName = 'Auto')]
param(
    [Parameter(Position = 0)]
    [string]$Target,

    [ValidateRange(1, 128)]
    [int]$MaxHops = 30,

    [ValidateRange(50, 60000)]
    [int]$TimeoutMs = 1000,

    [ValidateRange(0, 5)]
    [int]$Retries = 2,

    [switch]$ResolveNames,

    [ValidateRange(500, 60000)]
    [int]$ResolveTimeoutMs = 2000,

    [Parameter(ParameterSetName = 'IPv4')]
    [switch]$IPv4,

    [Parameter(ParameterSetName = 'IPv6')]
    [switch]$IPv6,

    [switch]$HybridTcp,

    [ValidateRange(1, 65535)]
    [int]$Port = 443,

    [Alias('Geo', 'GeoLookup', 'IpInfo', 'CountryInfo', 'Country', 'Asn')]
    [switch]$GeoInfo,

    [Alias('Database', 'MmdbFile', 'MmdbPath', 'Mmdb')]
    [string]$DbPath,

    [Alias('MmdbInspect')]
    [string]$MmdbInspectPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-SafeProperty {
    param($Object, [string]$PropertyName)
    if ($null -ne $Object -and $null -ne $Object.PSObject.Properties[$PropertyName]) {
        return $Object.PSObject.Properties[$PropertyName].Value
    }
    return $null
}

# .NET's Ping.Reply.RoundtripTime is 0 for every status except Success
# (Ping.Windows.cs sets rtt = 0 in the else branch), so it cannot report hop RTT.
# IcmpSendEcho2 / Icmp6SendEcho2 return the OS-measured RTT for TTL-expired replies too.
if (-not ('FastTraceRoute' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

public static class FastTraceRoute
{
    [StructLayout(LayoutKind.Sequential)]
    private struct IP_OPTION_INFORMATION
    {
        public byte Ttl;
        public byte Tos;
        public byte Flags;
        public byte OptionsSize;
        public IntPtr OptionsData;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ICMP_ECHO_REPLY
    {
        public uint Address;
        public uint Status;
        public uint RoundTripTime;
        public ushort DataSize;
        public ushort Reserved;
        public IntPtr Data;
        public IP_OPTION_INFORMATION Options;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern IntPtr IcmpCreateFile();

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern IntPtr Icmp6CreateFile();

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern bool IcmpCloseHandle(IntPtr handle);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint IcmpSendEcho2(IntPtr handle, IntPtr evt, IntPtr apc, IntPtr context,
        uint destination, IntPtr data, ushort dataSize, ref IP_OPTION_INFORMATION options,
        IntPtr reply, uint replySize, uint timeout);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint Icmp6SendEcho2(
        IntPtr handle, IntPtr evt, IntPtr apc, IntPtr context,
        byte[] sourceSocketAddress, byte[] destSocketAddress,
        IntPtr data, ushort dataSize, ref IP_OPTION_INFORMATION options,
        IntPtr reply, uint replySize, uint timeout);

    private const int Ipv4ReplyBufferSize = 64;   // same as CountryTraceRoute
    private const int Ipv6ReplyBufferSize = 128;  // ICMPV6_ECHO_REPLY_LH (36 bytes) + error payload
    private const int ErrorIoPending = 997;
    private const int StatusSuccess = 0;                        // IPStatus.Success
    private const int StatusGeneralFailure = 1;                 // IPStatus.GeneralFailure
    private const int StatusDestinationHostUnreachable = 11004; // IPStatus.DestinationHostUnreachable
    private const int StatusTimedOut = 11010;                   // IPStatus.TimedOut

    public sealed class Hop
    {
        public int Ttl;
        public int Status;      // System.Net.NetworkInformation.IPStatus value
        public int RttMs;
        public string Address = "";
        public string HostName = "";
        public string Error = "";
    }

    public static Hop[] Probe(string address, int[] ttls, int timeoutMs)
    {
        IPAddress targetIp = IPAddress.Parse(address);
        bool isIpv6 = (targetIp.AddressFamily == AddressFamily.InterNetworkV6);

        Hop[] hops = new Hop[ttls.Length];
        bool[] issued = new bool[ttls.Length];
        IntPtr[] replies = new IntPtr[ttls.Length];
        ManualResetEvent[] events = new ManualResetEvent[ttls.Length];
        int poolMinWorker = 0, poolMinIo = 0;
        bool poolRaised = false;

        int bufferSize = isIpv6 ? Ipv6ReplyBufferSize : Ipv4ReplyBufferSize;

        uint destination = 0;
        byte[] srcSockAddr = null;
        byte[] dstSockAddr = null;

        if (isIpv6)
        {
            srcSockAddr = new byte[28];
            srcSockAddr[0] = 23; // AF_INET6

            SocketAddress sa = new IPEndPoint(targetIp, 0).Serialize();
            dstSockAddr = new byte[28];
            for (int i = 0; i < Math.Min(sa.Size, 28); i++) { dstSockAddr[i] = sa[i]; }
        }
        else
        {
            destination = BitConverter.ToUInt32(targetIp.GetAddressBytes(), 0);
        }

        IntPtr icmp = isIpv6 ? Icmp6CreateFile() : IcmpCreateFile();
        if (icmp == new IntPtr(-1))
        {
            throw new InvalidOperationException((isIpv6 ? "Icmp6CreateFile" : "IcmpCreateFile") + " failed: " + Marshal.GetLastWin32Error());
        }

        try
        {
            for (int i = 0; i < ttls.Length; i++)
            {
                hops[i] = new Hop { Ttl = ttls[i] };
                events[i] = new ManualResetEvent(false);
                replies[i] = Marshal.AllocHGlobal(bufferSize);

                // Flags = 0 (no DF), exactly like CountryTraceRoute's zeroed IP_OPTION_INFORMATION.
                IP_OPTION_INFORMATION options = new IP_OPTION_INFORMATION { Ttl = (byte)ttls[i] };

                uint sent;
                if (isIpv6)
                {
                    sent = Icmp6SendEcho2(icmp, events[i].SafeWaitHandle.DangerousGetHandle(),
                        IntPtr.Zero, IntPtr.Zero, srcSockAddr, dstSockAddr, IntPtr.Zero, 0, ref options,
                        replies[i], (uint)bufferSize, (uint)timeoutMs);
                }
                else
                {
                    sent = IcmpSendEcho2(icmp, events[i].SafeWaitHandle.DangerousGetHandle(),
                        IntPtr.Zero, IntPtr.Zero, destination, IntPtr.Zero, 0, ref options,
                        replies[i], (uint)bufferSize, (uint)timeoutMs);
                }

                issued[i] = sent != 0 || Marshal.GetLastWin32Error() == ErrorIoPending;
                if (!issued[i])
                {
                    hops[i].Status = StatusTimedOut;
                    hops[i].Error = "send failed: " + Marshal.GetLastWin32Error();
                }
            }

            // One deadline for the whole burst, not one per TTL.
            Stopwatch clock = Stopwatch.StartNew();
            for (int i = 0; i < ttls.Length; i++)
            {
                if (!issued[i]) { continue; }
                int left = timeoutMs + 100 - (int)clock.ElapsedMilliseconds;
                if (left < 0) { left = 0; }
                events[i].WaitOne(left);
            }

            for (int i = 0; i < ttls.Length; i++)
            {
                if (!issued[i]) { continue; }
                if (!events[i].WaitOne(0))
                {
                    hops[i].Status = StatusTimedOut;
                    hops[i].Error = "timed out";
                    continue;
                }

                if (isIpv6)
                {
                    // ICMPV6_ECHO_REPLY_LH:
                    //   offset 0..1: sin6_port (2)
                    //   offset 2..5: sin6_flowinfo (4)
                    //   offset 6..21: sin6_addr (16 bytes IPv6)
                    //   offset 22..25: sin6_scope_id (4)
                    //   offset 26..27: padding (2)
                    //   offset 28..31: Status (4)
                    //   offset 32..35: RoundTripTime (4)
                    byte[] repBytes = new byte[36];
                    Marshal.Copy(replies[i], repBytes, 0, 36);

                    uint status = BitConverter.ToUInt32(repBytes, 28);
                    uint rtt = BitConverter.ToUInt32(repBytes, 32);

                    hops[i].Status = (int)status;
                    hops[i].RttMs = (int)rtt;

                    byte[] addrBytes = new byte[16];
                    Array.Copy(repBytes, 6, addrBytes, 0, 16);

                    bool allZero = true;
                    for (int b = 0; b < 16; b++)
                    {
                        if (addrBytes[b] != 0) { allZero = false; break; }
                    }

                    if (!allZero)
                    {
                        hops[i].Address = new IPAddress(addrBytes).ToString();
                    }
                }
                else
                {
                    ICMP_ECHO_REPLY reply = (ICMP_ECHO_REPLY)Marshal.PtrToStructure(replies[i], typeof(ICMP_ECHO_REPLY));
                    hops[i].Status = (int)reply.Status;
                    hops[i].RttMs = (int)reply.RoundTripTime;
                    if (reply.Address != 0)
                    {
                        hops[i].Address = new IPAddress(BitConverter.GetBytes(reply.Address)).ToString();
                    }
                }

            }
        }

        finally
        {
            for (int i = 0; i < ttls.Length; i++)
            {
                if (replies[i] != IntPtr.Zero) { Marshal.FreeHGlobal(replies[i]); }
                if (events[i] != null) { events[i].Dispose(); }
            }
            IcmpCloseHandle(icmp);
            if (poolRaised) { ThreadPool.SetMinThreads(poolMinWorker, poolMinIo); }
        }

        return hops;
    }

    // Connect-based TCP probes. A router that drops the SYN answers with ICMP TTL expired,
    // which the local stack swallows and retries, so lower TTLs can only time out (or fail
    // hard); the lowest TTL that reaches the target is therefore the last hop.
    public static Hop[] ProbeTcp(string address, int[] ttls, int port, int timeoutMs)
    {
        IPAddress targetIp = IPAddress.Parse(address);
        bool isIpv6 = (targetIp.AddressFamily == AddressFamily.InterNetworkV6);
        IPEndPoint endpoint = new IPEndPoint(targetIp, port);

        Hop[] hops = new Hop[ttls.Length];
        Socket[] sockets = new Socket[ttls.Length];
        Task[] connects = new Task[ttls.Length];
        int[] elapsed = new int[ttls.Length];
        bool[] issued = new bool[ttls.Length];

        try
        {
            for (int i = 0; i < ttls.Length; i++)
            {
                hops[i] = new Hop { Ttl = ttls[i] };

                try
                {
                    Socket socket = new Socket(targetIp.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                    // Windows defines IPV6_UNICAST_HOPS as 4, the same value .NET names
                    // IpTimeToLive; SocketOptionName.HopLimit is the receive-only ancillary
                    // option and setsockopt rejects it.
                    SocketOptionLevel ttlLevel = isIpv6 ? SocketOptionLevel.IPv6 : SocketOptionLevel.IP;
                    socket.SetSocketOption(ttlLevel, SocketOptionName.IpTimeToLive, ttls[i]);

                    long started = Stopwatch.GetTimestamp();
                    int slot = i;
                    // .NET 4.0 has no ConnectAsync(EndPoint); PowerShell 3.0 may run on 4.0.
                    Task connect = Task.Factory.FromAsync<IPEndPoint>(socket.BeginConnect, socket.EndConnect, endpoint, null);
                    // The RTT must be stamped when the connect settles, not when we get
                    // around to reading its task after the shared deadline.
                    connect.ContinueWith(t => elapsed[slot] = (int)((Stopwatch.GetTimestamp() - started) * 1000L / Stopwatch.Frequency),
                        TaskContinuationOptions.ExecuteSynchronously);
                    connects[i] = connect;
                    sockets[i] = socket;
                    issued[i] = true;
                }
                catch (Exception ex)
                {
                    hops[i].Status = StatusGeneralFailure;
                    hops[i].Error = "send failed: " + ex.Message;
                }
            }

            // One deadline for the whole burst, like the ICMP path.
            DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs + 100);
            for (int i = 0; i < ttls.Length; i++)
            {
                if (!issued[i]) { continue; }
                int left = (int)(deadline - DateTime.UtcNow).TotalMilliseconds;
                if (left < 0) { left = 0; }
                try { connects[i].Wait(left); }
                catch (AggregateException) { }
            }

            for (int i = 0; i < ttls.Length; i++)
            {
                if (!issued[i]) { continue; }

                if (!connects[i].IsCompleted)
                {
                    hops[i].Status = StatusTimedOut;
                    hops[i].Error = "timed out";
                    continue;
                }

                hops[i].RttMs = elapsed[i];

                if (connects[i].Status == TaskStatus.RanToCompletion)
                {
                    hops[i].Status = StatusSuccess;
                    hops[i].Address = targetIp.ToString();
                    continue;
                }

                Exception error = connects[i].Exception;
                if (error != null && error.InnerException != null) { error = error.InnerException; }

                SocketException socketError = error as SocketException;
                if (socketError == null)
                {
                    hops[i].Status = StatusGeneralFailure;
                    hops[i].Error = error != null ? error.Message : "unknown error";
                    continue;
                }

                switch (socketError.SocketErrorCode)
                {
                    case SocketError.ConnectionRefused:
                        // RST from the target: the destination was reached, the port is closed.
                        hops[i].Status = StatusSuccess;
                        hops[i].Address = targetIp.ToString();
                        hops[i].Error = "connection refused (port closed)";
                        break;
                    case SocketError.HostUnreachable:
                    case SocketError.NetworkUnreachable:
                    case SocketError.HostDown:
                    case SocketError.NetworkDown:
                        hops[i].Status = StatusDestinationHostUnreachable;
                        hops[i].Error = socketError.SocketErrorCode.ToString();
                        break;
                    default:
                        hops[i].Status = StatusGeneralFailure;
                        hops[i].Error = socketError.SocketErrorCode.ToString();
                        break;
                }
            }
        }
        finally
        {
            for (int i = 0; i < sockets.Length; i++)
            {
                if (sockets[i] == null) { continue; }
                try { sockets[i].Dispose(); } catch { }  // aborts still-pending connects
            }
        }

        return hops;
    }

    public static string[] ResolveNames(string[] addresses, int timeoutMs)
    {
        string[] dnsResults = new string[addresses.Length];
        string[] nbResults = new string[addresses.Length];
        Task[] dnsTasks = new Task[addresses.Length];
        Task[] nbTasks = new Task[addresses.Length];

        int poolMinWorker = 0, poolMinIo = 0;
        bool poolRaised = false;

        try
        {
            ThreadPool.GetMinThreads(out poolMinWorker, out poolMinIo);
            poolRaised = ThreadPool.SetMinThreads(Math.Max(poolMinWorker, addresses.Length * 2), poolMinIo);

            for (int i = 0; i < addresses.Length; i++)
            {
                int idx = i;
                string addr = addresses[i];
                // Task.Run is .NET 4.5; StartNew on the default scheduler is its 4.0 equivalent.
                dnsTasks[i] = Task.Factory.StartNew(() => { dnsResults[idx] = TryDns(addr); },
                    CancellationToken.None, TaskCreationOptions.None, TaskScheduler.Default);
                nbTasks[i] = Task.Factory.StartNew(() => { nbResults[idx] = TryNetbios(addr); },
                    CancellationToken.None, TaskCreationOptions.None, TaskScheduler.Default);
            }

            Task[] all = new Task[addresses.Length * 2];
            Array.Copy(dnsTasks, 0, all, 0, addresses.Length);
            Array.Copy(nbTasks, 0, all, addresses.Length, addresses.Length);
            Task.WaitAll(all, timeoutMs);
        }
        finally
        {
            if (poolRaised) { ThreadPool.SetMinThreads(poolMinWorker, poolMinIo); }
        }

        string[] results = new string[addresses.Length];
        for (int i = 0; i < addresses.Length; i++)
        {
            string dns = (dnsTasks[i].Status == TaskStatus.RanToCompletion) ? dnsResults[i] : "";
            string nb = (nbTasks[i].Status == TaskStatus.RanToCompletion) ? nbResults[i] : "";
            results[i] = !string.IsNullOrEmpty(dns) ? dns : nb;
        }
        return results;
    }

    private static string TryDns(string address)
    {
        try
        {
            IPHostEntry entry = Dns.GetHostEntry(address);
            if (!string.IsNullOrEmpty(entry.HostName) && entry.HostName != address)
                return entry.HostName;
        }
        catch { }
        return "";
    }

    private static string TryNetbios(string address)
    {
        try
        {
            if (!Environment.Is64BitProcess) return "";
            NbResult result = QueryNetbios(address);
            if (result == null) return "";

            foreach (var n in result.Names)
                if (!n.IsGroup && n.Suffix == 0 && !string.IsNullOrWhiteSpace(n.Name))
                    return n.Name;
            foreach (var n in result.Names)
                if (!n.IsGroup && n.Suffix == 0x20 && !string.IsNullOrWhiteSpace(n.Name))
                    return n.Name;
            foreach (var n in result.Names)
                if (!n.IsGroup && !string.IsNullOrWhiteSpace(n.Name))
                    return n.Name;
        }
        catch { }
        return "";
    }

    private const byte NcbReset = 0x32;
    private const byte NcbAstat = 0x33;
    private const byte NcbEnum = 0x37;
    private const byte NrcGoodRet = 0x00;

    [StructLayout(LayoutKind.Sequential)]
    private struct NCB
    {
        public byte ncb_command;
        public byte ncb_retcode;
        public byte ncb_lsn;
        public byte ncb_num;
        public IntPtr ncb_buffer;
        public ushort ncb_length;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] ncb_callname;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] ncb_name;
        public byte ncb_rto;
        public byte ncb_sto;
        public IntPtr ncb_post;
        public byte ncb_lana_num;
        public byte ncb_cmd_cplt;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 18)] public byte[] ncb_reserve;
        public IntPtr ncb_event;
    }

    [DllImport("netapi32.dll")]
    private static extern byte Netbios(ref NCB ncb);

    public sealed class NbName
    {
        public string Name = "";
        public byte Suffix;
        public bool IsGroup;
    }

    public sealed class NbResult
    {
        public string Mac = "";
        public List<NbName> Names = new List<NbName>();
    }

    private static NCB NewNcb(byte cmd, byte lana = 0)
    {
        return new NCB
        {
            ncb_command = cmd,
            ncb_lana_num = lana,
            ncb_callname = new byte[16],
            ncb_name = new byte[16],
            ncb_reserve = new byte[18],
        };
    }

    private static List<byte> EnumLanas()
    {
        const int size = 255;
        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            for (int i = 0; i < size; i++) Marshal.WriteByte(buf, i, 0);
            NCB ncb = NewNcb(NcbEnum);
            ncb.ncb_buffer = buf;
            ncb.ncb_length = size;
            byte rc = Netbios(ref ncb);
            if (rc != NrcGoodRet) return new List<byte>();
            int count = Marshal.ReadByte(buf, 0);
            var list = new List<byte>();
            for (int i = 0; i < count && i < 254; i++) list.Add(Marshal.ReadByte(buf, 1 + i));
            if (list.Count == 0) list.Add(0);
            return list;
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    private static NbResult QueryNetbios(string ip)
    {
        if (!Environment.Is64BitProcess) return null;

        Exception last = null;
        foreach (byte lana in EnumLanas())
        {
            try
            {
                NCB reset = NewNcb(NcbReset, lana);
                byte rc = Netbios(ref reset);
                if (rc != NrcGoodRet) continue;

                const int bufSize = 60 + 18 * 255;
                IntPtr buf = Marshal.AllocHGlobal(bufSize);
                try
                {
                    for (int i = 0; i < bufSize; i++) Marshal.WriteByte(buf, i, 0);

                    NCB ncb = NewNcb(NcbAstat, lana);
                    byte[] call = Encoding.ASCII.GetBytes(ip.PadRight(16, ' '));
                    Array.Copy(call, ncb.ncb_callname, 16);
                    ncb.ncb_callname[15] = 0x00;
                    byte[] local = Encoding.ASCII.GetBytes("*".PadRight(16, ' '));
                    Array.Copy(local, ncb.ncb_name, 16);
                    ncb.ncb_buffer = buf;
                    ncb.ncb_length = (ushort)bufSize;

                    rc = Netbios(ref ncb);
                    if (rc != NrcGoodRet && rc != 0x06) continue;

                    byte[] mac = new byte[6];
                    Marshal.Copy(buf, mac, 0, 6);
                    int nameCount = (ushort)Marshal.ReadInt16(buf, 58);

                    var names = new List<NbName>();
                    for (int i = 0; i < nameCount; i++)
                    {
                        int off = 60 + i * 18;
                        if (off + 18 > bufSize) break;
                        var raw = new byte[16];
                        Marshal.Copy(buf + off, raw, 0, 16);
                        ushort flags = (ushort)Marshal.ReadInt16(buf, off + 16);
                        names.Add(new NbName
                        {
                            Name = Encoding.ASCII.GetString(raw, 0, 15).TrimEnd(),
                            Suffix = raw[15],
                            IsGroup = (flags & 0x8000) != 0
                        });
                    }

                    return new NbResult { Mac = BitConverter.ToString(mac), Names = names };
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
            catch (Exception ex) { last = ex; }
        }

        return null;
    }
}
'@ -Language CSharp
}


function Resolve-TargetAddress {
    param(
        [string]$Name,
        [switch]$IPv4,
        [switch]$IPv6
    )

    $ip = $null
    if ([System.Net.IPAddress]::TryParse($Name, [ref]$ip)) {
        if ($IPv4 -and $ip.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
            throw "Target '$Name' is an IPv6 address, but -IPv4 was specified."
        }
        if ($IPv6 -and $ip.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
            throw "Target '$Name' is an IPv4 address, but -IPv6 was specified."
        }
        return $ip
    }

    try {
        $all = [System.Net.Dns]::GetHostAddresses($Name)
    }
    catch {
        throw "Could not resolve hostname '$Name': $($_.Exception.GetBaseException().Message)"
    }

    if (-not $all -or $all.Count -eq 0) {
        throw "Could not resolve hostname '$Name'."
    }

    if ($IPv4) {
        $v4 = $all |
            Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork } |
            Select-Object -First 1
        if (-not $v4) { throw "No IPv4 address found for '$Name'." }
        return $v4
    }

    if ($IPv6) {
        $v6 = $all |
            Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6 } |
            Select-Object -First 1
        if (-not $v6) { throw "No IPv6 address found for '$Name'." }
        return $v6
    }

    # Auto: prefer IPv6 if available, fallback to IPv4
    $v6 = $all |
        Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6 } |
        Select-Object -First 1
    if ($v6) { return $v6 }

    $v4 = $all |
        Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork } |
        Select-Object -First 1
    if ($v4) { return $v4 }

    throw "No IPv4 or IPv6 address found for '$Name'."
}

function Send-IcmpBurst {
    param(
        [string]$Address,
        [int[]]$Ttls,
        [int]$TimeoutMs
    )

    foreach ($hop in [FastTraceRoute]::Probe($Address, $Ttls, $TimeoutMs)) {
        [pscustomobject]@{
            Ttl     = $hop.Ttl
            Status  = [string][System.Net.NetworkInformation.IPStatus]$hop.Status
            Method  = 'Icmp'
            Address = if ($hop.Address) { [System.Net.IPAddress]::Parse($hop.Address) } else { $null }
            RttMs   = $hop.RttMs
            Name    = $hop.HostName
            Error   = $hop.Error
        }
    }
}

function Send-TcpBurst {
    param(
        [string]$Address,
        [int[]]$Ttls,
        [int]$Port,
        [int]$TimeoutMs
    )

    foreach ($hop in [FastTraceRoute]::ProbeTcp($Address, $Ttls, $Port, $TimeoutMs)) {
        [pscustomobject]@{
            Ttl     = $hop.Ttl
            Status  = [string][System.Net.NetworkInformation.IPStatus]$hop.Status
            Method  = 'Tcp'
            Address = if ($hop.Address) { [System.Net.IPAddress]::Parse($hop.Address) } else { $null }
            RttMs   = $hop.RttMs
            Name    = $hop.HostName
            Error   = $hop.Error
        }
    }
}

function Invoke-IcmpTrace {
    param(
        [string]$Address,
        [int[]]$Ttls,
        [int]$TimeoutMs,
        [int]$Retries,
        [int]$StopTtl
    )

    $result = @{}
    $pending = @($Ttls)
    $limit = $StopTtl

    for ($attempt = 0; $attempt -le $Retries -and $pending.Count -gt 0; $attempt++) {
        foreach ($row in (Send-IcmpBurst -Address $Address -Ttls $pending -TimeoutMs $TimeoutMs)) {
            $result[$row.Ttl] = $row
            if ($row.Status -eq 'Success' -and $row.Ttl -lt $limit) { $limit = $row.Ttl }
            if ($row.Status -eq 'TtlExpired' -and $row.Ttl -gt $limit) { $limit = $StopTtl }
        }

        # Do not retry past the destination, and only retry hops we have no answer for.
        $pending = @($pending | Where-Object {
                $_ -le $limit -and
                $result[$_].Status -notin @('Success', 'TtlExpired')
            })
    }

    [pscustomobject]@{
        Rows   = $result
        StopAt = $limit
    }
}

function Invoke-HybridTrace {
    param(
        [string]$Address,
        [int]$Port,
        [int]$MaxHops,
        [int]$TimeoutMs,
        [int]$Retries
    )

    # One TCP burst: a router-killed SYN is retransmitted by the OS within the same window,
    # so per-hop retries would only burn the timeout again.
    $result = @{}
    $tcpStopAt = $null
    foreach ($row in (Send-TcpBurst -Address $Address -Ttls @(1..$MaxHops) -Port $Port -TimeoutMs $TimeoutMs)) {
        if ($row.Status -eq 'Success') {
            # Rows come back in TTL order, so the first success is the last hop.
            if ($null -eq $tcpStopAt) {
                $tcpStopAt = $row.Ttl
                $result[$row.Ttl] = $row
            }
        }
        elseif ($row.Status -ne 'TimedOut') {
            # Partial intermediate observation; ICMP may still supply a better answer.
            $result[$row.Ttl] = $row
        }
    }

    # Everything below the TCP destination is invisible to a connect probe, so ICMP fills it.
    $icmpLimit = if ($null -ne $tcpStopAt) { $tcpStopAt - 1 } else { $MaxHops }
    $icmpStopAt = $null
    if ($icmpLimit -ge 1) {
        $icmp = Invoke-IcmpTrace -Address $Address -Ttls @(1..$icmpLimit) -TimeoutMs $TimeoutMs -Retries $Retries -StopTtl $icmpLimit
        $icmpStopAt = $icmp.StopAt
        foreach ($ttl in $icmp.Rows.Keys) {
            $icmpRow = $icmp.Rows[$ttl]
            # ICMP carries the responding router's address and RTT, so it wins wherever it
            # answered; keep the TCP observation only where ICMP saw nothing.
            if ($result.ContainsKey($ttl) -and $icmpRow.Status -eq 'TimedOut') { continue }
            $result[$ttl] = $icmpRow
        }
    }

    [pscustomobject]@{
        Rows   = $result
        StopAt = if ($null -ne $tcpStopAt) { $tcpStopAt } elseif ($null -ne $icmpStopAt) { $icmpStopAt } else { $MaxHops }
    }
}


function Resolve-DynamicPath {
    param([string]$Path)
    if (Test-Path $Path) {
        return (Resolve-Path $Path).Path
    }
    elseif ($PSScriptRoot -and (Test-Path (Join-Path $PSScriptRoot $Path))) {
        return (Resolve-Path (Join-Path $PSScriptRoot $Path)).Path
    }
    else {
        throw "File not found at '$Path'."
    }
}

function Get-GeoEnvironment {
    param(
        [string]$DbPath,
        [string]$MmdbInspectPath
    )

    $db = $null
    $inspect = $null

    try {
        $db = if (-not $DbPath) {
            $foundDb = Get-ChildItem -Path . -Filter *.mmdb -File -ErrorAction SilentlyContinue | Select-Object -First 1
            if (-not $foundDb -and $PSScriptRoot) {
                $foundDb = Get-ChildItem -Path $PSScriptRoot -Filter *.mmdb -File -ErrorAction SilentlyContinue | Select-Object -First 1
            }
            if ($foundDb) { $foundDb.FullName }
        }
        else { Resolve-DynamicPath $DbPath }
    }
    catch { $db = $null }

    try {
        $defaultInspect = 'mmdbinspect'
        $inspect = if (-not $MmdbInspectPath) {
            try { Resolve-DynamicPath "$defaultInspect.exe" }
            catch {
                try { Resolve-DynamicPath "$defaultInspect/$defaultInspect.exe" }
                catch { Resolve-DynamicPath "/Programs/$defaultInspect/$defaultInspect.exe" }
            }
        }
        else { Resolve-DynamicPath $MmdbInspectPath }
    }
    catch { $inspect = $null }

    [pscustomobject]@{
        Available   = [bool]($db -and $inspect)
        DbPath      = $db
        InspectPath = $inspect
    }
}


function Get-NameMap {
    param(
        [string[]]$Addresses,
        [int]$TimeoutMs
    )

    $nameMap = @{}
    if (-not $Addresses -or $Addresses.Count -eq 0) { return $nameMap }

    $names = [FastTraceRoute]::ResolveNames([string[]]$Addresses, $TimeoutMs)
    for ($i = 0; $i -lt $Addresses.Count; $i++) {
        if ($names[$i]) { $nameMap[[string]$Addresses[$i]] = $names[$i] }
    }
    return $nameMap
}

function Get-GeoInfoMap {
    param(
        [string[]]$Addresses,
        [string]$DbPath,
        [string]$InspectPath
    )

    $geoMap = @{}
    if (-not $Addresses -or $Addresses.Count -eq 0) { return $geoMap }

    $jsonLines = & $InspectPath -db $DbPath -include-build-time -include-networks-without-data -jsonl @Addresses
    foreach ($line in $jsonLines) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try {
            $item = $line | ConvertFrom-Json
            $asnVal = ''
            $companyVal = ''
            $countryVal = ''

            $rec = Get-SafeProperty $item 'record'
            if ($null -ne $rec) {
                # ASN: number only
                $rawAsn = Get-SafeProperty $rec 'asn'
                if ($null -eq $rawAsn) { $rawAsn = Get-SafeProperty $rec 'autonomous_system_number' }
                if ($null -ne $rawAsn) {
                    $asnVal = ([string]$rawAsn) -replace '\D', ''
                }

                # Company Name: get as_name
                $rawCompany = Get-SafeProperty $rec 'as_name'
                if ($null -eq $rawCompany) { $rawCompany = Get-SafeProperty $rec 'autonomous_system_organization' }
                if ($null -ne $rawCompany) {
                    $companyVal = [string]$rawCompany
                }

                # Country: use "country"
                $rawCountry = Get-SafeProperty $rec 'country'
                if ($null -ne $rawCountry) {
                    if ($rawCountry -is [string]) {
                        $countryVal = [string]$rawCountry
                    }
                    else {
                        $names = Get-SafeProperty $rawCountry 'names'
                        $enName = Get-SafeProperty $names 'en'
                        if ($null -ne $enName) {
                            $countryVal = [string]$enName
                        }
                        else {
                            $iso = Get-SafeProperty $rawCountry 'iso_code'
                            if ($null -ne $iso) { $countryVal = [string]$iso }
                        }
                    }
                }
            }

            $entry = @{
                ASN         = $asnVal
                CompanyName = $companyVal
                Country     = $countryVal
            }

            $req = Get-SafeProperty $item 'requested_lookup'
            if ($null -ne $req) {
                $geoMap[[string]$req] = $entry
                $parsedIp = $null
                if ([System.Net.IPAddress]::TryParse([string]$req, [ref]$parsedIp)) {
                    $geoMap[$parsedIp.ToString()] = $entry
                }
            }
        }
        catch {
            # Ignore unparseable lines
        }
    }

    return $geoMap
}

function ConvertTo-TargetHost {
    param([string]$Value)

    $text = $Value.Trim()
    if (-not $text) { return '' }

    $uri = $null
    if ([System.Uri]::TryCreate($text, [System.UriKind]::Absolute, [ref]$uri) -and $uri.Host) {
        return $uri.Host.TrimStart('[').TrimEnd(']')
    }
    return $text
}

function Get-LastHostNames {
    param([string]$Path)

    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }

    $inSection = $false
    $lines = foreach ($line in (Get-Content -LiteralPath $Path)) {
        if ($line -match '^\s*\[(.+)\]\s*$') {
            $inSection = ($Matches[1].Trim() -eq 'LastHostNames')
            continue
        }
        # ConvertFrom-StringData throws on a ';' line, so drop those before handing it the block.
        if ($inSection -and $line.Trim() -and -not $line.TrimStart().StartsWith(';')) { $line }
    }
    if (-not $lines) { return }

    try {
        $map = ($lines -join [Environment]::NewLine) | ConvertFrom-StringData
    }
    catch {
        # The cfg belongs to CountryTraceRoute; a bad line must not block the GUI.
        return
    }

    $entries = foreach ($pair in $map.GetEnumerator()) {
        $order = 0
        if (-not [int]::TryParse($pair.Key, [ref]$order)) { continue }
        [pscustomobject]@{ Order = $order; Name = $pair.Value }
    }

    @($entries | Sort-Object Order -Descending | ForEach-Object { $_.Name })
}


function Enable-DpiAwareness {
    if (-not ('FastTraceRouteDpi' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class FastTraceRouteDpi
{
    private const int LogPixelsX = 88;

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetProcessDpiAwarenessContext(IntPtr value);

    [DllImport("user32.dll", EntryPoint = "GetDpiForSystem")]
    private static extern uint GetDpiForSystemNative();

    [DllImport("user32.dll")]
    private static extern IntPtr GetDC(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

    [DllImport("gdi32.dll")]
    private static extern int GetDeviceCaps(IntPtr hdc, int index);

    [DllImport("shcore.dll", SetLastError = true)]
    private static extern int SetProcessDpiAwareness(int value);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetProcessDPIAware();

    public static uint GetDpiForSystem()
    {
        // GetDpiForSystem is Windows 10 1607+; the screen DC reports the same
        // system DPI on older versions once the process is DPI-aware.
        try { return GetDpiForSystemNative(); } catch { }
        IntPtr dc = GetDC(IntPtr.Zero);
        try { return (uint)GetDeviceCaps(dc, LogPixelsX); } finally { ReleaseDC(IntPtr.Zero, dc); }
    }

    public static bool Enable()
    {
        // DPI_AWARENESS_CONTEXT_SYSTEM_AWARE
        try { if (SetProcessDpiAwarenessContext(new IntPtr(-2))) return true; } catch { }
        // PROCESS_SYSTEM_DPI_AWARE
        try { if (SetProcessDpiAwareness(1) == 0) return true; } catch { }
        // Pre-8.1 fallback
        try { if (SetProcessDPIAware()) return true; } catch { }
        return false;
    }
}
'@ -Language CSharp
    }
    return [FastTraceRouteDpi]::Enable()
}

function Get-ProbeFunctionPrelude {
    $names = @(
        'Get-SafeProperty',
        'Resolve-TargetAddress',
        'Send-IcmpBurst',
        'Send-TcpBurst',
        'Invoke-IcmpTrace',
        'Invoke-HybridTrace',
        'Get-NameMap',
        'Get-GeoInfoMap'
    )

    $parts = foreach ($name in $names) {
        $definition = (Get-Item "function:$name").Definition
        "function $name {`n$definition`n}"
    }

    return ($parts -join [Environment]::NewLine)
}

function New-ProbeShell {
    $shell = [powershell]::Create()
    try {
        [void]$shell.AddScript((Get-ProbeFunctionPrelude))
        $handle = $shell.BeginInvoke()
        [void]$shell.EndInvoke($handle)
        $shell.Commands.Clear()
    }
    catch {
        $shell.Dispose()
        throw
    }
    return $shell
}

function Close-TraceShells {
    param($State)

    foreach ($shell in @($State.TryShell, $State.GeoShell)) {
        if ($null -eq $shell) { continue }
        try { $shell.Stop() } catch { }
        try { $shell.Dispose() } catch { }
    }

    $State.TryShell = $null
    $State.GeoShell = $null
    $State.ResolveJob = $null
    $State.TryJob = $null
    $State.RdnsJob = $null
    $State.GeoJob = $null
}

function Get-TraceErrorMessage {
    param($ErrorRecord)

    $exception = $ErrorRecord.Exception
    # EndInvoke wraps the script's own error; the inner exception carries the real text.
    while ($exception -is [System.Management.Automation.MethodInvocationException] -and $exception.InnerException) {
        $exception = $exception.InnerException
    }
    return $exception.Message
}

function Show-TraceError {
    param($Owner, [string]$Message)

    if ($Owner -and -not $Owner.IsDisposed) {
        [void][System.Windows.Forms.MessageBox]::Show($Owner, $Message, 'Fast Trace Route',
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Error)
    }
}

function ConvertTo-TryMap {
    param($Results, [bool]$UseTcp)

    $map = @{}
    if ($UseTcp) {
        $last = @($Results) | Select-Object -Last 1
        if ($null -ne $last) {
            foreach ($ttl in $last.Rows.Keys) {
                $map[[int]$ttl] = $last.Rows[$ttl]
            }
        }
    }
    else {
        foreach ($row in @($Results)) {
            $map[[int]$row.Ttl] = $row
        }
    }
    return $map
}

function Start-TraceTryJob {
    param($State)

    $shell = $State.TryShell
    $shell.Commands.Clear()

    if ($State.UseTcp) {
        [void]$shell.AddCommand('Invoke-HybridTrace')
        [void]$shell.AddParameter('Address', $State.Address)
        [void]$shell.AddParameter('Port', $State.Port)
        [void]$shell.AddParameter('MaxHops', $State.Hops)
        [void]$shell.AddParameter('TimeoutMs', $State.Timeout)
        [void]$shell.AddParameter('Retries', 0)
    }
    else {
        [void]$shell.AddCommand('Send-IcmpBurst')
        [void]$shell.AddParameter('Address', $State.Address)
        [void]$shell.AddParameter('Ttls', @(1..$State.Hops))
        [void]$shell.AddParameter('TimeoutMs', $State.Timeout)
    }

    $State.TryJob = [pscustomobject]@{
        Shell  = $shell
        Handle = $shell.BeginInvoke()
    }
}

function Start-TraceEnrichment {
    param($State, $Grid, $Geo)

    $State.Phase = 'Enrich'
    $State.EnrichClock = [System.Diagnostics.Stopwatch]::StartNew()

    $State.Addresses = @($Grid.Rows |
            ForEach-Object { [string]$_.Cells['Address'].Value } |
            Where-Object { $_ -and $_ -ne '*' } |
            Select-Object -Unique)

    $State.RdnsDone = -not $State.DoRdns
    $State.GeoDone = -not $Geo.Available

    if (-not $State.RdnsDone) {
        $shell = $State.TryShell
        $shell.Commands.Clear()
        [void]$shell.AddCommand('Get-NameMap')
        [void]$shell.AddParameter('Addresses', $State.Addresses)
        [void]$shell.AddParameter('TimeoutMs', $State.RdnsTimeout)
        $State.RdnsClock = [System.Diagnostics.Stopwatch]::StartNew()
        $State.RdnsJob = [pscustomobject]@{
            Shell  = $shell
            Handle = $shell.BeginInvoke()
        }
    }

    if (-not $State.GeoDone) {
        $shell = New-ProbeShell
        $State.GeoShell = $shell
        [void]$shell.AddCommand('Get-GeoInfoMap')
        [void]$shell.AddParameter('Addresses', $State.Addresses)
        [void]$shell.AddParameter('DbPath', $Geo.DbPath)
        [void]$shell.AddParameter('InspectPath', $Geo.InspectPath)
        $State.GeoClock = [System.Diagnostics.Stopwatch]::StartNew()
        $State.GeoJob = [pscustomobject]@{
            Shell  = $shell
            Handle = $shell.BeginInvoke()
        }
    }

    if ($State.RdnsDone -and $State.GeoDone) {
        $State.FinishAt = 500
    }
}

function Step-FastTraceGui {
    param($State, $Form, $Grid, $StatusLabel, $GoButton)

    if ($Form.IsDisposed) { return }

    try {
        if ($State.Phase -eq 'Resolve') {
            if (-not $State.ResolveJob.Handle.IsCompleted) { return }

            $results = @($State.ResolveJob.Shell.EndInvoke($State.ResolveJob.Handle))
            $State.ResolveJob.Shell.Commands.Clear()
            $State.ResolveJob = $null

            $address = $results | Select-Object -Last 1
            if ($null -eq $address) { throw 'Could not resolve the target address.' }

            $State.Address = $address.ToString()
            $State.Phase = 'Trace'
            $State.Sched = [System.Diagnostics.Stopwatch]::StartNew()
            $State.TraceClock = [System.Diagnostics.Stopwatch]::StartNew()
            $State.NextStart = 0
        }

        if ($State.Phase -eq 'Trace') {
            if ($State.TryJob -and $State.TryJob.Handle.IsCompleted) {
                $results = @($State.TryJob.Shell.EndInvoke($State.TryJob.Handle))
                $State.TryJob.Shell.Commands.Clear()
                $State.TryJob = $null

                $State.Try++
                $State.TryRows[$State.Try - 1] = ConvertTo-TryMap -Results $results -UseTcp $State.UseTcp
                Update-TraceGrid -Grid $Grid -TryRows $State.TryRows -Tries $State.Try -MaxHops $State.Hops

                if ($State.Try -ge 3) {
                    $State.TraceClock.Stop()
                    $StatusLabel.Text = "Trace route done in $($State.TraceClock.ElapsedMilliseconds) ms"
                    Start-TraceEnrichment -State $State -Grid $Grid -Geo $State.Geo
                    return
                }

                $State.NextStart = $State.Try * $State.Timeout
            }

            if (-not $State.TryJob -and
                $State.Try -lt 3 -and
                $State.Sched.ElapsedMilliseconds -ge $State.NextStart) {
                Start-TraceTryJob -State $State
            }
            return
        }

        if ($State.Phase -eq 'Enrich') {
            if ($State.RdnsJob -and $State.RdnsJob.Handle.IsCompleted) {
                $results = @($State.RdnsJob.Shell.EndInvoke($State.RdnsJob.Handle))
                $State.RdnsJob.Shell.Commands.Clear()
                $State.RdnsJob = $null
                $State.RdnsClock.Stop()
                $State.RdnsMs = $State.RdnsClock.ElapsedMilliseconds

                Update-TraceGridNames -Grid $Grid -NameMap (@($results) | Select-Object -Last 1)
                $StatusLabel.Text = "Reverse DNS done in $($State.RdnsMs) ms"
                $State.RdnsDone = $true
            }

            if ($State.GeoJob -and $State.GeoJob.Handle.IsCompleted) {
                $results = @($State.GeoJob.Shell.EndInvoke($State.GeoJob.Handle))
                $State.GeoJob.Shell.Commands.Clear()
                $State.GeoJob = $null
                $State.GeoClock.Stop()
                $State.GeoMs = $State.GeoClock.ElapsedMilliseconds

                Update-TraceGridGeo -Grid $Grid -GeoMap (@($results) | Select-Object -Last 1)
                $StatusLabel.Text = "Geo info done in $($State.GeoMs) ms"
                $State.GeoDone = $true
            }

            if ($State.RdnsDone -and $State.GeoDone) {
                if ($State.FinishAt -eq 0) {
                    $State.FinishAt = $State.EnrichClock.ElapsedMilliseconds + 500
                }
                elseif ($State.EnrichClock.ElapsedMilliseconds -ge $State.FinishAt) {
                    $StatusLabel.Text = 'Tracing complete'
                    $State.Phase = 'Done'
                    $State.Timer.Stop()
                    $GoButton.Enabled = $true
                    Close-TraceShells -State $State
                }
            }
        }
    }
    catch {
        $message = Get-TraceErrorMessage $_
        $State.Phase = 'Done'
        $State.Timer.Stop()
        Close-TraceShells -State $State
        if (-not $Form.IsDisposed) {
            $GoButton.Enabled = $true
            $StatusLabel.Text = 'Trace route failed'
            Show-TraceError -Owner $Form -Message $message
        }
    }
}

function Update-TraceGrid {
    param(
        $Grid,
        $TryRows,
        [int]$Tries,
        [int]$MaxHops
    )

    $Grid.SuspendLayout()
    try {
        # Stop at the destination the earliest try reached.
        $limit = $MaxHops
        for ($i = 0; $i -lt $Tries; $i++) {
            foreach ($ttl in $TryRows[$i].Keys) {
                if ($ttl -gt $limit) { continue }
                if ($TryRows[$i][$ttl].Status -eq 'Success') { $limit = $ttl }
                if ($TryRows[$i][$ttl].Status -eq 'TtlExpired') { break }
            }
        }

        # One layout pass; Rows.Add/RemoveAt runs the grid's layout, scrollbar and
        # selection machinery once per row.
        $Grid.RowCount = $limit

        for ($ttl = 1; $ttl -le $limit; $ttl++) {
            $row = $Grid.Rows[$ttl - 1]
            $firstReply = $null
            $lastSeen = $null
            $replies = 0

            for ($i = 0; $i -lt 3; $i++) {
                $hop = if ($i -lt $Tries) { $TryRows[$i][$ttl] } else { $null }
                $cell = $row.Cells["Time$($i + 1)"]

                if ($null -eq $hop) {
                    $cell.Value = ''
                    continue
                }

                $lastSeen = $hop
                if ($hop.Address) {
                    $replies++
                    if ($null -eq $firstReply) { $firstReply = $hop }
                    $cell.Value = if ($hop.RttMs -le 0) { '<1 ms' } else { "$($hop.RttMs) ms" }
                }
                else {
                    $cell.Value = '*'
                }
            }

            $marker = if ($replies -eq $Tries -and $Tries -gt 0) { [System.Drawing.Color]::LimeGreen } elseif ($replies -gt 0) { [System.Drawing.Color]::Gold } else { [System.Drawing.Color]::Red }
            $row.Cells['Hop'].Value = "  $ttl"
            $row.Cells['Hop'].Style.BackColor = $marker

            $display = if ($null -ne $firstReply) { $firstReply } else { $lastSeen }
            if ($null -eq $display) {
                $row.Cells['Address'].Value = '*'
                $row.Cells['Method'].Value = ''
                $row.Cells['Status'].Value = ''
                continue
            }

            $row.Cells['Address'].Value = if ($display.Address) { [string]$display.Address } else { '*' }
            $row.Cells['Method'].Value = if ($display.Method) { [string]$display.Method.ToUpper() }
            $row.Cells['Status'].Value = switch ($display.Status) {
                'Success' { 'Destination' }
                'TtlExpired' { '' }
                default { if ($display.Error) { $display.Error } else { $display.Status } }
            }
            $row.Cells['Status'].Style.ForeColor = if ($display.Status -in @('Success', 'TtlExpired')) {
                [System.Drawing.Color]::DimGray
            }
            else {
                [System.Drawing.Color]::Firebrick
            }
        }
    }
    finally {
        $Grid.ResumeLayout()
    }
}

function Update-TraceGridNames {
    param($Grid, $NameMap)

    if ($null -eq $NameMap) { return }

    $Grid.SuspendLayout()
    try {
        foreach ($row in $Grid.Rows) {
            $ip = [string]$row.Cells['Address'].Value
            if ($ip -and $ip -ne '*' -and $NameMap.ContainsKey($ip)) {
                $row.Cells['HostName'].Value = $NameMap[$ip]
            }
        }
    }
    finally {
        $Grid.ResumeLayout()
    }
}

function Update-TraceGridGeo {
    param($Grid, $GeoMap)

    if ($null -eq $GeoMap) { return }

    $Grid.SuspendLayout()
    try {
        foreach ($row in $Grid.Rows) {
            $ip = [string]$row.Cells['Address'].Value
            $record = if ($ip -and $GeoMap.ContainsKey($ip)) { $GeoMap[$ip] } else { $null }

            $row.Cells['ASN'].Value = if ($record) { $record['ASN'] } else { '' }
            $row.Cells['Company'].Value = if ($record) { $record['CompanyName'] } else { '' }
            $row.Cells['Country'].Value = if ($record) { $record['Country'] } else { '' }
        }
    }
    finally {
        $Grid.ResumeLayout()
    }
}

function Start-FastTraceRouteGui {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing

    [void](Enable-DpiAwareness)
    [System.Windows.Forms.Application]::EnableVisualStyles()

    $geo = Get-GeoEnvironment

    $form = New-Object System.Windows.Forms.Form
    $form.AutoScaleDimensions = New-Object System.Drawing.SizeF(96, 96)
    $form.AutoScaleMode = [System.Windows.Forms.AutoScaleMode]::Dpi
    $form.Text = 'Fast Trace Route'
    $form.ClientSize = New-Object System.Drawing.Size(912, 600)
    $form.MinimumSize = New-Object System.Drawing.Size(912, 420)
    $form.StartPosition = 'CenterScreen'
    $form.Font = New-Object System.Drawing.Font('Segoe UI', 9)

    $top = New-Object System.Windows.Forms.Panel
    $top.Dock = 'Top'
    $top.Height = 85

    $panelInput = New-Object System.Windows.Forms.FlowLayoutPanel
    $panelInput.Dock = 'Top'

    $mainInput = New-Object System.Windows.Forms.ComboBox
    $mainInput.Size = New-Object System.Drawing.Size(700, 25)
    $mainInput.DropDownStyle = 'DropDown'
    $mainInput.AutoCompleteMode = 'SuggestAppend'
    $mainInput.AutoCompleteSource = 'ListItems'

    # CountryTraceRoute writes LastHostNames newest-first; make them the combo's suggestions.
    foreach ($recent in (Get-LastHostNames -Path (Join-Path $PSScriptRoot 'CountryTraceRoute.cfg'))) {
        [void]$mainInput.Items.Add($recent)
    }

    $modeCombo = New-Object System.Windows.Forms.ComboBox
    $modeCombo.Size = New-Object System.Drawing.Size(80, 25)
    $modeCombo.DropDownStyle = 'DropDownList'
    [void]$modeCombo.Items.AddRange(@('Automatic', 'IPv4', 'IPv6'))
    $modeCombo.SelectedIndex = 0

    $go = New-Object System.Windows.Forms.Button
    $go.Text = 'Go'
    $go.Size = New-Object System.Drawing.Size(80, 25)
    $form.AcceptButton = $go

    $panelItems = @($mainInput, $modeCombo, $go)
    0..($panelItems.Count - 1) | ForEach-Object {
        $item = $panelItems[$_]
        if ($_ % 2 -eq 0) {
            $item.Margin = New-Object System.Windows.Forms.Padding(0)
        }
        else {
            $item.Margin = New-Object System.Windows.Forms.Padding(12, 0, 12, 0)
        }
        if ($item.PSObject.Properties['FlatStyle']) {
            $item.FlatStyle = 'System'
        }
        $panelInput.Controls.Add($item)
    }

    $panelOptions = New-Object System.Windows.Forms.FlowLayoutPanel
    $panelOptions.Dock = 'Bottom'

    $lblMax = New-Object System.Windows.Forms.Label
    $lblMax.Text = 'Max hops:'

    $numMax = New-Object System.Windows.Forms.NumericUpDown
    $numMax.Size = New-Object System.Drawing.Size(45, 25)
    $numMax.Minimum = 1
    $numMax.Maximum = 128
    $numMax.Value = $MaxHops

    $lblTimeout = New-Object System.Windows.Forms.Label
    $lblTimeout.Text = 'Timeout (ms):'

    $numTimeout = New-Object System.Windows.Forms.NumericUpDown
    $numTimeout.Size = New-Object System.Drawing.Size(55, 25)
    $numTimeout.Minimum = 50
    $numTimeout.Maximum = 60000
    $numTimeout.Value = $TimeoutMs

    $chkResolve = New-Object System.Windows.Forms.CheckBox
    $chkResolve.Text = 'Resolve names (rDNS) timeout (ms):'
    $chkResolve.AutoSize = $true
    $chkResolve.Checked = $true

    $numRdns = New-Object System.Windows.Forms.NumericUpDown
    $numRdns.Size = New-Object System.Drawing.Size(55, 25)
    $numRdns.Minimum = 500
    $numRdns.Maximum = 60000
    $numRdns.Value = $ResolveTimeoutMs

    $lblMethod = New-Object System.Windows.Forms.Label
    $lblMethod.Text = 'Method:'

    $cboMethod = New-Object System.Windows.Forms.ComboBox
    $cboMethod.Size = New-Object System.Drawing.Size(90, 25)
    $cboMethod.DropDownStyle = 'DropDownList'
    [void]$cboMethod.Items.AddRange(@('ICMP', 'Hybrid TCP'))
    $cboMethod.SelectedIndex = 0

    $lblPort = New-Object System.Windows.Forms.Label
    $lblPort.Text = 'Port:'

    $numPort = New-Object System.Windows.Forms.NumericUpDown
    $numPort.Size = New-Object System.Drawing.Size(55, 25)
    $numPort.Minimum = 1
    $numPort.Maximum = 65535
    $numPort.Value = $Port
    $numPort.Enabled = $false

    $panelItems = @($lblMax, $numMax, $lblTimeout, $numTimeout, $chkResolve, $numRdns, $lblMethod, $cboMethod, $lblPort, $numPort)
    0..($panelItems.Count - 1) | ForEach-Object {
        $item = $panelItems[$_]
        $margin = New-Object System.Windows.Forms.Padding(0)
        if ($_ -gt 0 -and $_ % 2 -eq 0) {
            $margin.Left = 33
        }
        if ($item -is [System.Windows.Forms.Label]) {
            $margin.Top = 2
            $item.AutoSize = $true
        }
        $item.Margin = $margin
        if ($item.PSObject.Properties['FlatStyle']) {
            $item.FlatStyle = 'System'
        }
        $panelOptions.Controls.Add($item)
    }

    $grid = New-Object System.Windows.Forms.DataGridView
    $grid.Dock = 'Fill'
    $grid.ReadOnly = $true
    $grid.AllowUserToAddRows = $false
    $grid.AllowUserToDeleteRows = $false
    $grid.AllowUserToResizeRows = $false
    $grid.AllowUserToOrderColumns = $false
    $grid.RowHeadersVisible = $false
    $grid.SelectionMode = 'FullRowSelect'
    $grid.MultiSelect = $false
    $grid.EditMode = 'EditProgrammatically'
    $grid.BorderStyle = 'None'
    $grid.BackgroundColor = [System.Drawing.Color]::White
    #$grid.DefaultCellStyle.BackColor = [System.Drawing.Color]::White
    #$grid.DefaultCellStyle.SelectionBackColor = [System.Drawing.Color]::White
    #$grid.DefaultCellStyle.SelectionForeColor = [System.Drawing.Color]::Black
    $grid.ColumnHeadersDefaultCellStyle.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
    $grid.ColumnHeadersHeightSizeMode = 'AutoSize'
    # DoubleBuffered is False by default; without it a full repaint is drawn straight
    # to the window DC and takes ~6x longer (measured 205 ms vs 31 ms for 30x11 cells).
    # $null index: SetValue(obj, value) is .NET 4.5+, and PowerShell 3.0 may run on 4.0.
    [System.Windows.Forms.Control].GetProperty('DoubleBuffered', [System.Reflection.BindingFlags]'Instance,NonPublic').SetValue($grid, $true, $null)
    # Rows are output only: no sort, no edit, no visible selection.
    # $sender instead of $grid: a handler must not depend on this function's scope.
    $grid.Add_SelectionChanged({ param($sender, $eventArgs) $sender.ClearSelection() })

    $columns = @(
        @{ Name = 'Hop'; Header = 'Hop'; Weight = 43 },
        @{ Name = 'Time1'; Header = 'Time 1'; Weight = 55 },
        @{ Name = 'Time2'; Header = 'Time 2'; Weight = 55 },
        @{ Name = 'Time3'; Header = 'Time 3'; Weight = 55 },
        @{ Name = 'Address'; Header = 'IP Address'; Weight = 98 },
        @{ Name = 'HostName'; Header = 'Host Name'; Weight = 170 },
        @{ Name = 'ASN'; Header = 'ASN'; Weight = 50 },
        @{ Name = 'Company'; Header = 'Company Name'; Weight = 120 },
        @{ Name = 'Country'; Header = 'Country'; Weight = 96 },
        @{ Name = 'Method'; Header = 'Method'; Weight = 59 },
        @{ Name = 'Status'; Header = 'Status / Error'; Weight = 96 }
    )

    foreach ($definition in $columns) {
        $column = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $column.Name = $definition.Name
        $column.HeaderText = $definition.Header
        $column.SortMode = 'NotSortable'
        $column.ReadOnly = $true
        $column.AutoSizeMode = 'Fill'
        $column.FillWeight = $definition.Weight
        [void]$grid.Columns.Add($column)
    }

    $status = New-Object System.Windows.Forms.StatusStrip
    $statusLabel = New-Object System.Windows.Forms.ToolStripStatusLabel
    $statusLabel.Spring = $true
    $statusLabel.TextAlign = 'MiddleLeft'
    $statusLabel.Text = if ($geo.Available) { 'Trace route ready, Geo IP info available' } else { 'Trace route ready, no Geo IP info' }
    [void]$status.Items.Add($statusLabel)

    $state = @{
        Phase       = 'Idle'          # Idle | Resolve | Trace | Enrich | Done
        Timer       = $null
        Geo         = $geo
        Address     = ''
        Hops        = 0
        Timeout     = 0
        Port        = 0
        UseTcp      = $false
        DoRdns      = $false
        RdnsTimeout = 0
        Sched       = $null
        NextStart   = 0
        TraceClock  = $null
        EnrichClock = $null
        FinishAt    = 0
        Try         = 0
        TryRows     = @($null, $null, $null)
        TryShell    = $null
        GeoShell    = $null
        ResolveJob  = $null
        TryJob      = $null
        RdnsJob     = $null
        GeoJob      = $null
        RdnsClock   = $null
        GeoClock    = $null
        RdnsDone    = $false
        GeoDone     = $false
        RdnsMs      = 0
        GeoMs       = 0
        Addresses   = @()
    }

    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 50
    $state.Timer = $timer
    $timer.Add_Tick({
            Step-FastTraceGui -State $state -Form $form -Grid $grid -StatusLabel $statusLabel -GoButton $go
        })

    $cboMethod.Add_SelectedIndexChanged({
            $numPort.Enabled = ($cboMethod.SelectedItem -eq 'Hybrid TCP')
        })

    $chkResolve.Add_CheckedChanged({
            $numRdns.Enabled = $chkResolve.Checked
        })

    $mainInput.Add_KeyDown({
            if ($_.KeyCode -eq [System.Windows.Forms.Keys]::Enter) {
                $go.PerformClick()
                $_.SuppressKeyPress = $true
            }
        })

    $go.Add_Click({
            $raw = $mainInput.Text.Trim()
            if (-not $raw) { return }

            $target = ConvertTo-TargetHost $raw
            if (-not $target) { return }

            if ($mainInput.Items.Contains($target)) { $mainInput.Items.Remove($target) }
            $mainInput.Items.Insert(0, $target)
            $mainInput.Text = $target

            $go.Enabled = $false
            $grid.Rows.Clear()
            $statusLabel.Text = 'Tracing in progress'

            try {
                $state.Phase = 'Resolve'
                $state.Address = ''
                $state.Hops = [int]$numMax.Value
                $state.Timeout = [int]$numTimeout.Value
                $state.Port = [int]$numPort.Value
                $state.UseTcp = ($cboMethod.SelectedItem -eq 'Hybrid TCP')
                $state.DoRdns = $chkResolve.Checked
                $state.RdnsTimeout = [int]$numRdns.Value
                $state.Try = 0
                $state.TryRows = @($null, $null, $null)
                $state.NextStart = 0
                $state.FinishAt = 0
                $state.RdnsDone = $false
                $state.GeoDone = $false
                $state.RdnsJob = $null
                $state.GeoJob = $null
                $state.Geo = $geo

                Close-TraceShells -State $state
                $state.TryShell = New-ProbeShell

                $mode = [string]$modeCombo.SelectedItem
                $shell = $state.TryShell
                [void]$shell.AddCommand('Resolve-TargetAddress')
                [void]$shell.AddParameter('Name', $target)
                if ($mode -eq 'IPv4') { [void]$shell.AddParameter('IPv4', $true) }
                if ($mode -eq 'IPv6') { [void]$shell.AddParameter('IPv6', $true) }
                $state.ResolveJob = [pscustomobject]@{
                    Shell  = $shell
                    Handle = $shell.BeginInvoke()
                }

                $timer.Start()
            }
            catch {
                $message = Get-TraceErrorMessage $_
                $state.Phase = 'Done'
                $timer.Stop()
                Close-TraceShells -State $state
                $go.Enabled = $true
                $statusLabel.Text = 'Trace route failed'
                Show-TraceError -Owner $form -Message $message
            }
        })

    $form.Add_FormClosing({
            $state.Phase = 'Done'
            $timer.Stop()
            Close-TraceShells -State $state
        })

    # Mouse resizing sends a WM_SIZE per step; deferring the grid's own layout drops
    # the cost of a step from ~35 ms to ~10 ms (measured, 30x11 cells).
    $form.Add_ResizeBegin({ $grid.SuspendLayout() })
    $form.Add_ResizeEnd({ $grid.ResumeLayout() })

    $form.Add_Shown({ $mainInput.Focus() })

    # Fill must be added before the docked edges so it receives the remaining space.
    $form.Controls.Add($grid)
    $form.Controls.Add($top)
    $form.Controls.Add($status)
    @($panelInput, $panelOptions) | ForEach-Object {
        $_.Padding = New-Object System.Windows.Forms.Padding(12)
        $_.AutoSize = $true
        $_.FlowDirection = 'LeftToRight'
        $_.WrapContents = $false
        [void]$top.Controls.Add($_)
    }

    # WinForms' one-shot AutoScaleMode.Dpi pass is unreliable here; scale the whole
    # tree manually. GetDpiForSystem, not form.DeviceDpi, which stays 96 under
    # .NET Framework even when the process is DPI-aware. Scale(SizeF) runs
    # ScaleControl, which scales Margin and Padding too; the deprecated
    # Scale(float, float) overload only scales bounds.
    $dpiScale = [FastTraceRouteDpi]::GetDpiForSystem() / 96.0
    if ($dpiScale -ne 1.0) {
        $form.AutoScaleDimensions = $form.CurrentAutoScaleDimensions  # pin ratio to 1: no double scale
        $form.Scale((New-Object System.Drawing.SizeF([float]$dpiScale, [float]$dpiScale)))
    }

    [void]$form.ShowDialog()
    $form.Dispose()
    $timer.Dispose()
}

if ($PSBoundParameters.Count -eq 0) {
    Start-FastTraceRouteGui
    return
}

if (-not $Target) {
    throw 'Target is required when running the script with parameters.'
}

if ($IPv4 -and $IPv6) {
    throw 'Cannot specify both -IPv4 and -IPv6.'
}

$enableGeo = $GeoInfo.IsPresent -or [bool]$DbPath

$resolvedDb = $null
$resolvedInspect = $null

if ($enableGeo) {
    $geoEnv = Get-GeoEnvironment -DbPath $DbPath -MmdbInspectPath $MmdbInspectPath

    if (-not $geoEnv.DbPath) {
        if ($DbPath) { throw "MMDB database file not found at '$DbPath'." }
        throw 'No .mmdb database file found in current directory.'
    }
    if (-not $geoEnv.InspectPath) {
        if ($MmdbInspectPath) { throw "mmdbinspect executable not found at '$MmdbInspectPath'." }
        throw "mmdbinspect executable not found at default path 'mmdbinspect/mmdbinspect.exe'."
    }

    $resolvedDb = $geoEnv.DbPath
    $resolvedInspect = $geoEnv.InspectPath
}

$address = Resolve-TargetAddress -Name $Target -IPv4:$IPv4.IsPresent -IPv6:$IPv6.IsPresent

if ($HybridTcp) {
    Write-Host ('Tracing {0} ({1}) over TCP port {2}, max {3} hops, timeout {4} ms' -f $Target, $address, $Port, $MaxHops, $TimeoutMs)
}
else {
    Write-Host ('Tracing {0} ({1}), max {2} hops, timeout {3} ms' -f $Target, $address, $MaxHops, $TimeoutMs)
}

$clock = [System.Diagnostics.Stopwatch]::StartNew()
$trace = if ($HybridTcp) {
    Invoke-HybridTrace -Address $address.ToString() -Port $Port -MaxHops $MaxHops -TimeoutMs $TimeoutMs -Retries $Retries
}
else {
    Invoke-IcmpTrace -Address $address.ToString() -Ttls @(1..$MaxHops) -TimeoutMs $TimeoutMs -Retries $Retries -StopTtl $MaxHops
}

$clock.Stop()
Write-Host ('Trace route done in {0} ms' -f $clock.ElapsedMilliseconds)

$result = $trace.Rows
$limit = $trace.StopAt
$baseRows = foreach ($ttl in 1..$limit) {
    $row = $result[$ttl]

    [pscustomobject]@{
        Hop     = $ttl
        Address = if ($row.Address) { $row.Address.ToString() } else { '*' }
        Status  = $row.Status
        Method  = $row.Method
        RttMs   = $row.RttMs
        Name    = ''
    }
}

if ($ResolveNames) {
    $rdnsClock = [System.Diagnostics.Stopwatch]::StartNew()

    # Resolve reverse DNS once for the unique hop addresses.
    $uniqueIps = @($baseRows |
            Where-Object { $_.Address -and $_.Address -ne '*' } |
            ForEach-Object { $_.Address } |
            Select-Object -Unique)
    $nameMap = Get-NameMap -Addresses $uniqueIps -TimeoutMs $ResolveTimeoutMs

    foreach ($r in $baseRows) {
        if ($r.Address -and $r.Address -ne '*' -and $nameMap.ContainsKey($r.Address)) {
            $r.Name = $nameMap[$r.Address]
        }
    }

    $rdnsClock.Stop()
    Write-Host ('Reverse DNS done in {0} ms' -f $rdnsClock.ElapsedMilliseconds)
}

if ($enableGeo) {
    $geoClock = [System.Diagnostics.Stopwatch]::StartNew()

    # Perform one mmdbinspect pass before showing output
    $uniqueIps = @($baseRows | Where-Object { $_.Address -and $_.Address -ne '*' } | ForEach-Object { $_.Address } | Select-Object -Unique)
    $geoMap = Get-GeoInfoMap -Addresses $uniqueIps -DbPath $resolvedDb -InspectPath $resolvedInspect

    $geoClock.Stop()
    Write-Host ('Geo info done in {0} ms' -f $geoClock.ElapsedMilliseconds)
}

$rows = foreach ($r in $baseRows) {
    $props = [ordered]@{
        Hop     = $r.Hop
        Address = $r.Address
        Status  = $r.Status
        RttMs   = $r.RttMs
        Method  = $r.Method
    }

    if ($ResolveNames) {
        $props['Name'] = $r.Name
    }

    if ($enableGeo) {
        $geoRecord = if ($r.Address -and $geoMap.ContainsKey($r.Address)) {
            $geoMap[$r.Address]
        }
        else {
            @{ ASN = ''; CompanyName = ''; Country = '' }
        }

        $props['ASN'] = $geoRecord.ASN
        $props['Company Name'] = $geoRecord.CompanyName
        $props['Country'] = $geoRecord.Country
    }

    [pscustomobject]$props
}

$rows | Format-Table -AutoSize
