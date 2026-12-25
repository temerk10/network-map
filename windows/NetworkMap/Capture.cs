using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using NetworkMap.Core;

namespace NetworkMap;

/// <summary>A network card that can be captured on.</summary>
public sealed partial record Adapter(string Id, string Name, string Description, List<string> Addresses, bool IsUp, double Speed, bool IsLoopback)
{
    /// <summary>The addresses of the router that this card uses. A VPN often has none.</summary>
    public List<string> Routers { get; init; } = [];

    /// <summary>Whether this computer uses this card for the internet.</summary>
    public bool IsInternet { get; init; }

    int number;     // What Windows calls the card in its list of neighbors.

    public string Label => Name + (Addresses.FirstOrDefault() is { } address ? $" ({address})" : IsUp ? "" : " (not connected)");

    public static List<Adapter> GetAll()
    {
        var found = new List<(Adapter Adapter, long Received)>();
        var internet = FindInternetAddress();
        foreach (var card in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (card.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
            var addresses = card.GetIPProperties().UnicastAddresses.Select(a => a.Address)
                .OrderBy(a => a.AddressFamily != AddressFamily.InterNetwork).Select(a => a.ToString().Split('%')[0]).ToList();
            var loopback = card.NetworkInterfaceType == NetworkInterfaceType.Loopback;
            var up = card.OperationalStatus == OperationalStatus.Up;
            var routers = card.GetIPProperties().GatewayAddresses.Select(g => g.Address)
                .Where(a => !a.Equals(IPAddress.Any) && !a.Equals(IPAddress.IPv6Any))
                .OrderBy(a => a.AddressFamily != AddressFamily.InterNetwork).Select(a => a.ToString().Split('%')[0]).Distinct().ToList();
            found.Add((new Adapter(card.Id, loopback ? "This computer only" : card.Name, card.Description, addresses, up,
                loopback || card.Speed <= 0 ? 0 : card.Speed, loopback)
            {
                Routers = routers, IsInternet = internet != null && addresses.Contains(internet),
                number = card.Supports(NetworkInterfaceComponent.IPv4) ? card.GetIPProperties().GetIPv4Properties()?.Index ?? 0 : 0,
            }, card.GetIPStatistics().BytesReceived));
        }
        return [.. found.OrderBy(f => f.Adapter.IsLoopback).ThenBy(f => !f.Adapter.IsUp)
            .ThenBy(f => !f.Adapter.IsInternet).ThenBy(f => f.Adapter.Addresses.Count == 0).ThenByDescending(f => f.Received).Select(f => f.Adapter)];
    }

    /// <summary>The address this computer uses for the internet. Connecting a UDP socket sends nothing.</summary>
    static string? FindInternetAddress()
    {
        try
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            socket.Connect(IPAddress.Parse("192.0.2.1"), 9);  // Kept free for examples, so it's never a local one.
            return (socket.LocalEndPoint as IPEndPoint)?.Address.ToString();
        }
        catch (SocketException)
        {
            return null;  // There is no connection.
        }
    }

    /// <summary>The MAC of the router, if Windows has talked to it lately. This asks nobody.</summary>
    public unsafe string? FindRouterMac()
    {
        foreach (var address in Routers.Select(IPAddress.Parse).Where(a => a.AddressFamily == AddressFamily.InterNetwork))
        {
            // A MIB_IPNET_ROW2: the address at 0, the card at 28, the MAC at 40 and its length at 72.
            var row = stackalloc byte[88];
            new Span<byte>(row, 88).Clear();
            *(ushort*)row = 2;
            address.GetAddressBytes().CopyTo(new Span<byte>(row + 4, 4));
            *(int*)(row + 28) = number;
            if (GetNeighbor(row) != 0 || *(int*)(row + 72) != 6) continue;
            var mac = new ReadOnlySpan<byte>(row + 40, 6);
            if (mac.ContainsAnyExcept((byte)0)) return Convert.ToHexString(mac).ToLowerInvariant().Chunk(2).Select(c => new string(c)).Aggregate((a, b) => a + ":" + b);
        }
        return null;
    }

    [LibraryImport("iphlpapi", EntryPoint = "GetIpNetEntry2")]
    private static unsafe partial int GetNeighbor(byte* row);
}

/// <summary>Something went wrong that the person should read about.</summary>
public sealed class CaptureException(string message, bool needsAdmin = false) : Exception(message)
{
    public bool NeedsAdmin => needsAdmin;
}

/// <summary>Reads packets from a network card on a thread of its own until it is disposed.</summary>
public abstract class Capture : IDisposable
{
    volatile bool stopping;
    Thread? thread;

    protected bool Stopping => stopping;
    public virtual long Dropped => 0;

    /// <summary>Called when the capture ends by itself, for example when the card is unplugged.</summary>
    public event Action<string>? Failed;

    public static bool IsAdmin
    {
        get
        {
            using var user = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator);
        }
    }

    public static Capture Open(Adapter adapter) => Npcap.IsInstalled ? new NpcapCapture(adapter) : new BasicCapture(adapter);

    public void Start(Action<Packet> add)
    {
        thread = new Thread(() =>
        {
            try
            {
                Run(add);
            }
            catch (Exception error) when (error is CaptureException or SocketException or ObjectDisposedException)
            {
                if (!stopping) Failed?.Invoke("The capture stopped: " + error.Message);
            }
            finally
            {
                Close();
            }
        }) { IsBackground = true, Name = "Capture" };
        thread.Start();
    }

    protected abstract void Run(Action<Packet> add);
    protected abstract void Close();

    public void Dispose()
    {
        stopping = true;
        if (thread == null) Close();
        else thread.Join(2000);
    }

    protected static double Now => (DateTime.UtcNow - DateTime.UnixEpoch).TotalSeconds;
}

/// <summary>
/// Captures with what Windows has built in. It needs admin rights, and only sees IPv4 traffic of
/// this computer, without the router's hardware address.
/// </summary>
sealed class BasicCapture : Capture
{
    const int ReceiveAll = unchecked((int)0x98000001);
    readonly Socket socket;

    public BasicCapture(Adapter adapter)
    {
        if (!IsAdmin) throw new CaptureException("Capturing needs admin rights.", needsAdmin: true);
        var address = adapter.Addresses.Select(IPAddress.Parse).FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
            ?? throw new CaptureException($"{adapter.Name} has no IPv4 address, so there is nothing to capture on it.");
        socket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP);
        try
        {
            socket.ReceiveBufferSize = 16 * 1024 * 1024;
            socket.ReceiveTimeout = 300;
            socket.Bind(new IPEndPoint(address, 0));
            socket.IOControl(ReceiveAll, BitConverter.GetBytes(1), new byte[4]);
        }
        catch (SocketException error)
        {
            socket.Dispose();
            throw new CaptureException($"Can't capture on {adapter.Name}: {error.Message}");
        }
    }

    protected override void Run(Action<Packet> add)
    {
        var buffer = new byte[65536];
        while (!Stopping)
        {
            int size;
            try
            {
                size = socket.Receive(buffer);
            }
            catch (SocketException error) when (error.SocketErrorCode == SocketError.TimedOut)
            {
                continue;
            }
            if (size > 0) add(new Packet(Now, 101, size, buffer[..size]));
        }
    }

    protected override void Close() => socket.Dispose();
}

/// <summary>Captures with Npcap, the driver that Wireshark uses, when it is installed.</summary>
sealed unsafe class NpcapCapture : Capture
{
    nint handle;
    readonly int link;
    long dropped;

    public override long Dropped => Interlocked.Read(ref dropped);

    public NpcapCapture(Adapter adapter)
    {
        var name = @"\Device\NPF_" + (adapter.IsLoopback ? "Loopback" : adapter.Id);
        var error = stackalloc byte[256];
        handle = Npcap.OpenLive(name, 65535, 1, 200, error);
        // Some Wi-Fi cards refuse to listen to traffic for other devices.
        if (handle == 0) handle = Npcap.OpenLive(name, 65535, 0, 200, error);
        if (handle == 0)
            throw new CaptureException($"Can't capture on {adapter.Name}: {Marshal.PtrToStringUTF8((nint)error)}", needsAdmin: !IsAdmin);
        Npcap.SetBuffer(handle, 16 * 1024 * 1024);
        link = Npcap.DataLink(handle);
    }

    protected override void Run(Action<Packet> add)
    {
        var counts = stackalloc uint[16];
        var next = 0L;
        while (!Stopping)
        {
            var result = Npcap.Next(handle, out var header, out var data);
            if (result < 0) throw new CaptureException(Marshal.PtrToStringUTF8(Npcap.GetError(handle)) ?? "unknown error");
            if (result == 1)
                add(new Packet(header->Seconds + header->Microseconds / 1e6, link, (int)header->Length,
                    new ReadOnlySpan<byte>(data, (int)header->Stored).ToArray()));
            if (Environment.TickCount64 < next) continue;
            next = Environment.TickCount64 + 1000;
            if (Npcap.Stats(handle, counts) == 0) Interlocked.Exchange(ref dropped, counts[1]);
        }
    }

    protected override void Close()
    {
        if (handle != 0) Npcap.Close(handle);
        handle = 0;
    }
}

static unsafe partial class Npcap
{
    const string Library = "wpcap";
    static readonly string Folder = Path.Combine(Environment.SystemDirectory, "Npcap");

    [StructLayout(LayoutKind.Sequential)]
    public struct Header
    {
        public int Seconds, Microseconds;
        public uint Stored, Length;
    }

    /// <summary>Whether it is there now. It can be installed while the app is open.</summary>
    public static bool IsInstalled => File.Exists(Path.Combine(Folder, "wpcap.dll"));

    static Npcap() => NativeLibrary.SetDllImportResolver(typeof(Npcap).Assembly, (name, _, _) =>
    {
        if (name != Library) return 0;
        // wpcap.dll needs Packet.dll, which is in the same folder.
        NativeLibrary.Load(Path.Combine(Folder, "Packet.dll"));
        return NativeLibrary.Load(Path.Combine(Folder, "wpcap.dll"));
    });

    [LibraryImport(Library, EntryPoint = "pcap_open_live", StringMarshalling = StringMarshalling.Utf8)]
    public static partial nint OpenLive(string device, int most, int everything, int wait, byte* error);
    [LibraryImport(Library, EntryPoint = "pcap_setbuff")]
    public static partial int SetBuffer(nint handle, int size);
    [LibraryImport(Library, EntryPoint = "pcap_datalink")]
    public static partial int DataLink(nint handle);
    [LibraryImport(Library, EntryPoint = "pcap_next_ex")]
    public static partial int Next(nint handle, out Header* header, out byte* data);
    [LibraryImport(Library, EntryPoint = "pcap_stats")]
    public static partial int Stats(nint handle, uint* counts);
    [LibraryImport(Library, EntryPoint = "pcap_geterr")]
    public static partial nint GetError(nint handle);
    [LibraryImport(Library, EntryPoint = "pcap_close")]
    public static partial void Close(nint handle);
}
