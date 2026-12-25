using System.Collections.Concurrent;
using System.Net;
using System.Runtime.InteropServices;
using NetworkMap.Core;

namespace NetworkMap;

/// <summary>
/// Asks the DNS server for the names of outside addresses that the traffic doesn't name. This is
/// the only thing that sends anything to the network. The same rules as lookup.py on Linux.
/// </summary>
public sealed partial class Lookup(Network network)
{
    const double TryAgain = 600;       // Seconds until an address without a name is asked for again.
    const int MaxKept = 5000;

    readonly ConcurrentDictionary<string, (string Name, long When)> known = new();
    readonly SemaphoreSlim workers = new(4);
    volatile bool on = true;

    /// <summary>Turning it off also takes the names it found off the map.</summary>
    public bool IsOn
    {
        get => on;
        set
        {
            on = value;
            if (!value) network.ClearLookedUp();
        }
    }

    /// <summary>Look up the outside devices on the map that have no name yet.</summary>
    public void Name(IEnumerable<Device> devices)
    {
        if (!on) return;
        var now = Environment.TickCount64;
        foreach (var address in devices.Where(d => d.Kind == DeviceKind.Remote && d.Names.Count == 0).SelectMany(d => d.Addresses))
        {
            var found = known.TryGetValue(address, out var old);
            if (found && old.Name != "") network.SetLookedUp(address, old.Name);
            else if (!found || now - old.When > TryAgain * 1000)
            {
                if (known.Count >= MaxKept) known.Clear();
                known[address] = ("", now);
                _ = AskAsync(address);
            }
        }
    }

    async Task AskAsync(string address)
    {
        await workers.WaitAsync();
        try
        {
            if (!on)
            {
                known.TryRemove(address, out _);
                return;
            }
            var name = await Task.Run(() => Ask(address));
            known[address] = (name, Environment.TickCount64);
            if (name != "" && on) network.SetLookedUp(address, name);
        }
        finally
        {
            workers.Release();
        }
    }

    // Dns.GetHostEntry isn't used because Windows then also asks the address itself for its name.

    const ushort Pointer = 12;
    const uint NoNetBios = 0x80, NoMulticast = 0x800;

    [StructLayout(LayoutKind.Sequential)]
    struct Record
    {
        public nint Next, Name;
        public ushort Type, Length;
        public uint Flags, Lifetime, Reserved;
        public nint Target;            // For the kind of record that is asked for here.
    }

    [LibraryImport("dnsapi", EntryPoint = "DnsQuery_W", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int Query(string name, ushort type, uint options, nint extra, out nint records, nint reserved);

    [LibraryImport("dnsapi", EntryPoint = "DnsRecordListFree")]
    private static partial void Free(nint records, int kind);

    /// <summary>Return the registered name of an address, or "" if it has none.</summary>
    static string Ask(string address)
    {
        var raw = IPAddress.Parse(address).GetAddressBytes();
        var question = raw.Length == 4
            ? string.Join(".", raw.Reverse()) + ".in-addr.arpa"
            : string.Join(".", Convert.ToHexString(raw).ToLowerInvariant().Reverse()) + ".ip6.arpa";
        if (Query(question, Pointer, NoNetBios | NoMulticast, 0, out var records, 0) != 0) return "";
        try
        {
            for (var at = records; at != 0;)
            {
                var record = Marshal.PtrToStructure<Record>(at);
                if (record.Type == Pointer)
                {
                    var name = Packet.Clean(System.Text.Encoding.UTF8.GetBytes(Marshal.PtrToStringUni(record.Target) ?? "")).TrimEnd('.');
                    return name.Length > 253 ? name[..253] : name;
                }
                at = record.Next;
            }
            return "";
        }
        finally
        {
            Free(records, 1);
        }
    }
}
