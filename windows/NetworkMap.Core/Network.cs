using System.Net;
using System.Net.Sockets;

namespace NetworkMap.Core;

public enum DeviceKind { Self, Device, Router, Remote, Everyone }

/// <summary>One device on the map. It can have several addresses.</summary>
public sealed class Device
{
    public required string Id;
    public DeviceKind Kind;
    public string? Mac;
    public string? Gateway;            // The router that leads to an outside address.
    public string Label = "", Note = "";
    public List<string> Addresses = [], Names = [];
    public SortedSet<int> Vlans = [];
    public bool IsLookedUp;            // The name comes from looking up the address.
    public long Sent, Received, Packets;
    public double Score;
    public int Warning;                // 0 for none, 1 for worth a look, 2 for serious.
}

/// <summary>The traffic between two devices. Index 0 is from A to B, 1 is back.</summary>
public sealed class Link
{
    public required string A, B;
    public string? Via;
    public readonly long[] Bytes = new long[2], Packets = new long[2];
    public double Score;
    public string Group = Protocols.Other;
    public Dictionary<string, long> ProtocolBytes = [];
    public List<string> TopProtocols = [];
    public string Key => A + "|" + B;
    public long Total => Bytes[0] + Bytes[1];
}

public sealed record Warning(int Id, bool IsAttack, bool IsSerious, string Title, string Seen, string Advice,
    string? Device, string? Peer, double First, double Last);

public sealed record Map(List<Device> Devices, List<Link> Links, int HiddenLocal, int HiddenRemote, List<Warning> Warnings);

public sealed record Row(long Id, double Time, int Length, string Source, string Target,
    string SourceAddress, string TargetAddress, string Protocol, string Group, string Info,
    string Vlan, string? SourceMac, string? TargetMac, string Payload);

/// <summary>Which packets of a chosen device to list.</summary>
public enum Way { Both, Received, Sent }

/// <summary>
/// Keeps the packets seen so far, and works out the map of devices from them. The same rules as
/// network.py in the Linux version. Safe to use from several threads.
/// </summary>
public sealed class Network
{
    const int MaxPackets = 200_000, MaxAddresses = 5000;
    const long MaxStored = 128L * 1024 * 1024;
    const int MaxOnSide = 12, MaxLinks = 60;
    const int MaxVlans = 16;           // For each address, so invented tags can't use up the memory.
    const double HalfLife = 30;        // Seconds until old traffic counts half as much.

    abstract class Counted
    {
        public double Score, Last;
        public double Faded(double now) => Score * Math.Pow(0.5, Math.Max(0, now - Last) / HalfLife);
        public void AddScore(double now, double amount) => (Score, Last) = (Faded(now) + amount, Math.Max(Last, now));
    }

    /// <summary>Everything seen for one IP address (or one MAC, for traffic without IP).</summary>
    sealed class Address : Counted
    {
        public readonly string Text;
        public readonly bool IsLocal = true;
        public readonly string? Net;   // Its /24 or /64 network, or null if it isn't an IP address.
        public string? Mac;
        public bool Arp;
        public readonly HashSet<int> Vlans = [];
        public long Sent, Received, Packets;

        public Address(string text)
        {
            Text = text;
            if (text.Length == 17 && text[2] == ':' && text[5] == ':' || !IPAddress.TryParse(text, out var ip)) return;
            var raw = ip.GetAddressBytes();
            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                IsLocal = raw[0] is 10 or 127 or 0 || raw[0] == 172 && raw[1] >> 4 == 1
                    || raw[0] == 192 && raw[1] == 168 || raw[0] == 169 && raw[1] == 254;
                Net = $"4:{raw[0]}.{raw[1]}.{raw[2]}";
            }
            else
            {
                IsLocal = raw[0] == 0xFE && raw[1] >> 6 == 2 || raw[0] >> 1 == 0x7E || IPAddress.IPv6Loopback.Equals(ip);
                Net = "6:" + Convert.ToHexString(raw, 0, 8);
            }
        }
    }

    sealed class Traffic : Counted
    {
        public readonly long[] Bytes = new long[2], Packets = new long[2];
        public readonly Dictionary<string, long> Protocols = [];
    }

    readonly Lock guard = new();
    LatestPackets packets = new();
    long stored;
    Dictionary<string, Address> addresses = [];
    Dictionary<(string, string), Traffic> links = [];
    Store<string, List<string>> names = new(MaxAddresses, () => []);
    Dictionary<string, string> reverse = [];          // From address lookups seen in the traffic.
    readonly Dictionary<string, string> lookedUp = [];  // Filled in by the app.
    Dictionary<(string, int), string> services = [];  // Protocols recognized on ports of their own.
    HashSet<string> own = [];
    string ownName = "";
    HashSet<string> ownNetworks = [];                 // Only the IPv6 ones.
    List<string> routerAddresses = [];                // Of the router that this computer uses.
    string? routerMac;
    Watcher watcher = new([]);
    double firstTime, lastTime;

    public int Generation { get; private set; }
    public long Total { get; private set; }
    public long TotalBytes { get; private set; }
    public double Seconds { get { lock (guard) return Math.Max(0, lastTime - firstTime); } }

    /// <summary>
    /// Forget everything. ownAddresses are those of the computer running this, and router and mac
    /// those of the router that it uses, if known.
    /// </summary>
    public void Reset(IEnumerable<string>? ownAddresses = null, string name = "", double speed = 0,
        IEnumerable<string>? router = null, string? mac = null)
    {
        lock (guard)
        {
            Generation++;
            packets = new();
            (stored, Total, TotalBytes, firstTime, lastTime) = (0, 0, 0, 0, 0);
            (addresses, links, services, reverse) = ([], [], [], []);
            names = new(MaxAddresses, () => []);
            (own, ownName) = ([.. ownAddresses ?? []], name);
            ownNetworks = [.. own.Select(a => new Address(a).Net).OfType<string>().Where(n => n[0] == '6')];
            (routerAddresses, routerMac) = ([.. router ?? []], mac);
            watcher = new(own, speed);
        }
    }

    /// <summary>Use a name that was looked up for an address, if the traffic doesn't give a better one.</summary>
    public void SetLookedUp(string address, string name)
    {
        lock (guard) lookedUp[address] = name;
    }

    public void ClearLookedUp()
    {
        lock (guard) lookedUp.Clear();
    }

    // Adding packets

    public void Add(Packet packet)
    {
        lock (guard)
        {
            packet.Id = ++Total;
            TotalBytes += packet.Length;
            if (Total == 1) firstTime = packet.Time;
            lastTime = Math.Max(lastTime, packet.Time);
            packets.Add(packet);
            stored += packet.Data.Length;
            while (packets.Count > MaxPackets || stored > MaxStored) stored -= packets.RemoveFirst().Data.Length;

            foreach (var (key, name) in packet.Names)
            {
                var known = names[key];
                known.Remove(name);
                known.Insert(0, name);
                if (known.Count > 5) known.RemoveAt(5);
            }
            foreach (var (key, name) in packet.Reverse)
                if (reverse.Count < MaxAddresses || reverse.ContainsKey(key)) reverse[key] = name;
            Recognize(packet);
            Count(packet);
            packet.TargetIsLocal = addresses.TryGetValue(packet.Target, out var target) && target.IsLocal;
            watcher.Add(packet);
        }
    }

    /// <summary>Name the rest of a conversation after a packet that showed what it is.</summary>
    void Recognize(Packet p)
    {
        if (p.SourcePort is not { } sourcePort || p.TargetPort is not { } targetPort || p.Protocol == "UDP") return;
        var (source, target) = ((p.Source, sourcePort), (p.Target, targetPort));
        if (p.Protocol == "TCP")
        {
            p.Protocol = services.GetValueOrDefault(source) ?? services.GetValueOrDefault(target) ?? p.Protocol;
        }
        else if (Protocols.PortName(sourcePort) == null && Protocols.PortName(targetPort) == null
            && Protocols.GroupOf(p.Protocol) != Protocols.Other && services.Count < MaxAddresses)
        {
            services[sourcePort > targetPort ? target : source] = p.Protocol;  // The lower port is nearly always the server's.
        }
    }

    void Count(Packet p)
    {
        if (p.Source == "" || p.Target == "") return;
        var (source, target) = (FindAddress(p.Source), FindAddress(p.Target));
        if (source == null || target == null) return;
        source.Mac = p.SourceMac ?? source.Mac;
        source.Arp |= p.IsArp;
        if (p.Target != Packet.Everyone) target.Mac = p.TargetMac ?? target.Mac;
        source.Sent += p.Length;
        target.Received += p.Length;
        foreach (var address in new[] { source, target })
        {
            address.Packets++;
            address.AddScore(p.Time, p.Length);
            if (address.Vlans.Count < MaxVlans) address.Vlans.UnionWith(p.Vlans);
        }
        if (p.Source == p.Target) return;
        var forward = string.CompareOrdinal(p.Source, p.Target) < 0;
        var key = forward ? (p.Source, p.Target) : (p.Target, p.Source);
        if (!links.TryGetValue(key, out var link)) links[key] = link = new Traffic();
        link.Bytes[forward ? 0 : 1] += p.Length;
        link.Packets[forward ? 0 : 1]++;
        link.Protocols[p.Protocol] = link.Protocols.GetValueOrDefault(p.Protocol) + p.Length;
        link.AddScore(p.Time, p.Length);
    }

    Address? FindAddress(string text)
    {
        if (!addresses.TryGetValue(text, out var address) && addresses.Count < MaxAddresses)
            addresses[text] = address = new Address(text);
        return address;
    }

    // Working out who is who

    /// <summary>The MAC of the router that this computer uses, or null if it isn't known yet.</summary>
    string? FindRouterUsed() => routerMac ?? routerAddresses.Select(a => addresses.GetValueOrDefault(a)?.Mac)
        .FirstOrDefault(m => !string.IsNullOrEmpty(m) && m != NoMac);

    /// <summary>
    /// The MACs of routers: the one this computer uses, and those seen at work. A card that carries
    /// traffic for several outside networks is a router.
    /// </summary>
    HashSet<string> FindRouters()
    {
        var outside = new Dictionary<string, HashSet<string>>();
        var inside = new HashSet<string>();
        foreach (var a in addresses.Values)
        {
            if (string.IsNullOrEmpty(a.Mac)) continue;
            if (a.IsLocal) inside.Add(a.Mac);
            else if (!own.Contains(a.Text))
            {
                if (!outside.TryGetValue(a.Mac, out var nets)) outside[a.Mac] = nets = [];
                nets.Add(a.Net!);
            }
        }
        // One IPv6 network can also be the device's own public address.
        var routers = outside.Where(o => o.Value.Count > 1 || o.Value.First()[0] == '4' || !inside.Contains(o.Key)).Select(o => o.Key).ToHashSet();
        if (Total > 0 && FindRouterUsed() is { } used) routers.Add(used);
        return routers;
    }

    const string NoMac = "00:00:00:00:00:00";

    (Dictionary<string, string> Belongs, Dictionary<string, Device> Devices) FindDevices()
    {
        var routers = FindRouters();
        var subnets = addresses.Values.Where(a => a.IsLocal && a.Mac != null && !routers.Contains(a.Mac) && a.Net != null)
            .Select(a => a.Net!).ToHashSet();
        var ownMacs = addresses.Values.Where(a => own.Contains(a.Text) && a.Mac is not (null or NoMac)).Select(a => a.Mac!).ToHashSet();
        var belongs = new Dictionary<string, string>();
        var devices = new Dictionary<string, Device>();
        // Some captures have no MACs, so then the router goes by its address.
        var used = FindRouterUsed() ?? routerAddresses.FirstOrDefault();
        foreach (var (text, a) in addresses)
        {
            var mac = a.Mac == NoMac ? null : a.Mac;
            var isRouter = mac != null && routers.Contains(mac);
            var isOwnMac = mac != null && ownMacs.Contains(mac);
            string id;
            DeviceKind kind;
            if (text == Packet.Everyone) (id, kind) = (text, DeviceKind.Everyone);
            else if (own.Contains(text) || isOwnMac && !isRouter) (id, kind) = ("self", DeviceKind.Self);
            else if (isRouter)
            {
                var mine = routerAddresses.Contains(text) || a.Net != null && ownNetworks.Contains(a.Net)
                    || a.IsLocal && (a.Net == null || a.Arp || subnets.Contains(a.Net)
                        || text.StartsWith("fe80:", StringComparison.OrdinalIgnoreCase));
                (id, kind) = !mine ? (text, DeviceKind.Remote) : isOwnMac ? ("self", DeviceKind.Self) : (mac!, DeviceKind.Router);
            }
            else if (mac == null && routerAddresses.Contains(text)) (id, kind) = (used!, DeviceKind.Router);
            else if (a.IsLocal || mac != null) (id, kind) = (mac ?? text, DeviceKind.Device);
            else (id, kind) = (text, DeviceKind.Remote);

            belongs[text] = id;
            if (!devices.TryGetValue(id, out var device))
                devices[id] = device = new Device { Id = id, Kind = kind, Mac = mac };
            // Others only show the VLAN of whoever they talk to.
            if (kind is not (DeviceKind.Remote or DeviceKind.Everyone)) device.Vlans.UnionWith(a.Vlans);
            if (kind == DeviceKind.Remote && isRouter)
            {
                device.Gateway = isOwnMac ? "self" : mac;
                device.Mac = null;
            }
            else if (kind == DeviceKind.Remote) device.Gateway = used;
            if (a.Net != null) device.Addresses.Add(text);
            device.Sent += a.Sent;
            device.Received += a.Received;
            device.Packets += a.Packets;
            device.Score += a.Faded(lastTime);
        }
        // A router that only passes traffic on has no address of its own to show.
        foreach (var mac in routers.Where(m => !ownMacs.Contains(m)))
            devices.TryAdd(mac, new Device { Id = mac, Kind = DeviceKind.Router, Mac = mac });
        // The one this computer uses is there even while it has nothing to do.
        if (Total > 0 && used != null && !ownMacs.Contains(used) && (routers.Contains(used) || routers.Count == 0))
        {
            if (!devices.TryGetValue(used, out var router))
                devices[used] = router = new Device { Id = used, Kind = DeviceKind.Router };
            router.Addresses.AddRange(routerAddresses.Where(a => !belongs.ContainsKey(a)));
        }
        foreach (var device in devices.Values) SetLabel(device);
        return (belongs, devices);
    }

    void SetLabel(Device device)
    {
        var known = new List<string>(device.Mac != null ? names.Find(device.Mac) ?? [] : []);
        foreach (var text in device.Addresses)
            known.AddRange((names.Find(text) ?? []).Where(n => !known.Contains(n)).ToList());
        // What an address is registered as says less than what someone asked for, so it comes
        // last. It is often the hosting company.
        foreach (var text in device.Addresses)
        {
            if (ReverseName(text) is not { } registered || known.Contains(registered)) continue;
            device.IsLookedUp |= known.Count == 0;
            known.Add(registered);
        }
        device.Names = [.. known.Take(5)];
        // An IPv4 address is easier to recognize than an IPv6 one.
        device.Addresses = [.. device.Addresses.OrderBy(a => a.Contains(':')).ThenBy(a => a, StringComparer.Ordinal)];
        var address = device.Addresses.FirstOrDefault() ?? device.Mac ?? "";
        var name = known.FirstOrDefault();
        (device.Label, device.Note) = device.Kind switch
        {
            DeviceKind.Everyone => ("Everyone", "broadcast"),
            DeviceKind.Self => (ownName != "" ? ownName : "This computer", address),
            DeviceKind.Router => (name ?? "Router", address),
            _ => (name ?? address, name != null ? address : ""),
        };
    }

    /// <summary>The devices and links to draw: the busiest lately, or the busiest overall.</summary>
    public Map GetMap(bool byTotal = false)
    {
        lock (guard)
        {
            var (belongs, devices) = FindDevices();
            var warnings = GetWarnings(belongs);
            var shown = new Dictionary<string, Device>();
            int Choose(int most, params DeviceKind[] kinds)
            {
                var group = devices.Values.Where(d => kinds.Contains(d.Kind)).OrderBy(d => d.Kind != DeviceKind.Self)
                    .ThenByDescending(d => byTotal ? d.Sent + d.Received : d.Score).ToList();
                foreach (var device in group.Take(most)) shown[device.Id] = device;
                return Math.Max(0, group.Count - most);
            }
            var hiddenLocal = Choose(MaxOnSide, DeviceKind.Self, DeviceKind.Device);
            var hiddenRemote = Choose(MaxOnSide, DeviceKind.Remote);
            Choose(4, DeviceKind.Router, DeviceKind.Everyone);

            var drawn = new Dictionary<(string, string), Link>();
            foreach (var ((first, second), traffic) in links)
            {
                var (a, b) = (belongs[first], belongs[second]);
                if (a == b || !shown.ContainsKey(a) || !shown.ContainsKey(b)) continue;
                var swap = string.CompareOrdinal(a, b) > 0 ? 1 : 0;
                if (swap == 1) (a, b) = (b, a);
                if (!drawn.TryGetValue((a, b), out var link))
                {
                    var via = shown[a].Gateway ?? shown[b].Gateway;
                    drawn[(a, b)] = link = new Link
                        { A = a, B = b, Via = via != null && shown.ContainsKey(via) && via != a && via != b ? via : null };
                }
                for (var way = 0; way < 2; way++)
                {
                    link.Bytes[way] += traffic.Bytes[way ^ swap];
                    link.Packets[way] += traffic.Packets[way ^ swap];
                }
                foreach (var (protocol, size) in traffic.Protocols)
                    link.ProtocolBytes[protocol] = link.ProtocolBytes.GetValueOrDefault(protocol) + size;
                link.Score += byTotal ? traffic.Bytes.Sum() : traffic.Faded(lastTime);
            }

            var result = drawn.Values.OrderByDescending(l => l.Score).Take(MaxLinks).ToList();
            foreach (var link in result)
            {
                link.Group = link.ProtocolBytes.GroupBy(p => Protocols.GroupOf(p.Key)).MaxBy(g => g.Sum(p => p.Value))!.Key;
                link.TopProtocols = [.. link.ProtocolBytes.OrderByDescending(p => p.Value).Take(6).Select(p => p.Key)];
            }
            foreach (var device in shown.Values)
                device.Warning = warnings.Where(w => w.Device == device.Id).Select(w => w.IsSerious ? 2 : 1).DefaultIfEmpty().Max();
            return new Map([.. shown.Values], result, hiddenLocal, hiddenRemote, warnings);
        }
    }

    /// <summary>The warnings, worst and newest first, with names in place of addresses.</summary>
    List<Warning> GetWarnings(Dictionary<string, string> belongs)
    {
        string NameOf(string? address) => address == null ? "" : address == Packet.Everyone ? "everyone" : FindName(address);
        string? DeviceOf(string? address) => address == null ? null : belongs.GetValueOrDefault(address);
        return [.. watcher.Findings.Select((f, number) =>
        {
            var (source, target) = (NameOf(f.Source), NameOf(f.Target));
            string Fill(string text) => string.Join(source, text.Split("{src}").Select(part => part.Replace("{dst}", target)));
            return new Warning(number, f.IsAttack, f.IsSerious, Fill(f.Title), Fill(f.Seen), Fill(Advice.For(f.Rule)),
                DeviceOf(f.Source ?? f.Target), f.Source == null ? null : DeviceOf(f.Target),
                Math.Max(0, f.First - firstTime), Math.Max(0, f.Last - firstTime));
        }).OrderBy(w => !w.IsSerious).ThenByDescending(w => Math.Round(w.Last, 1))];
    }

    // The packet list

    /// <summary>
    /// The newest matching packets, oldest first, and whether some were left out. Every word must
    /// match; a "-" in front means it must not, "port:443" means that port and "vlan:10" that VLAN.
    /// way leaves out what the device does the other way.
    /// </summary>
    public (List<Row> Rows, bool More) GetRows(string words = "", string? device = null, string? peer = null,
        long after = 0, long before = 0, int limit = 300, Way way = Way.Both)
    {
        lock (guard)
        {
            var tests = words.ToLowerInvariant().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Select(word =>
            {
                var wanted = !(word[0] == '-' && word.Length > 1);
                if (!wanted) word = word[1..];
                int? port = word.StartsWith("port:") && int.TryParse(word[5..], out var number) ? number : null;
                int? vlan = word.StartsWith("vlan:") && int.TryParse(word[5..], out number) ? number : null;
                return (Wanted: wanted, Word: word, Port: port, Vlan: vlan);
            }).ToList();
            HashSet<string>? mine = null, theirs = null;
            if (device != null)
            {
                var belongs = FindDevices().Belongs;
                mine = [.. belongs.Where(b => b.Value == device).Select(b => b.Key)];
                if (peer != null) theirs = [.. belongs.Where(b => b.Value == peer).Select(b => b.Key)];
            }

            bool Matches(Packet p)
            {
                if (mine != null)
                {
                    var (from, to) = (mine.Contains(p.Source), mine.Contains(p.Target));
                    if (theirs == null ? !(from && way != Way.Received || to && way != Way.Sent) : !(from && theirs.Contains(p.Target) || to && theirs.Contains(p.Source)))
                        return false;
                }
                return tests.All(t => t.Wanted == (t.Port != null ? p.SourcePort == t.Port || p.TargetPort == t.Port
                    : t.Vlan != null ? p.Vlans.Contains(t.Vlan.Value) : Contains(p, t.Word)));
            }

            var found = new List<Row>();
            var more = false;
            var last = before > 0 ? before - 1 : Total;
            for (var id = last; id > after && packets.Get(id) is { } p; id--)
            {
                if (!Matches(p)) continue;
                if (found.Count == limit)
                {
                    more = true;
                    break;
                }
                found.Add(MakeRow(p, device != null));
            }
            found.Reverse();
            return (found, more);
        }
    }

    /// <summary>One line of the list. inspect adds what it carries, which takes longer to find out.</summary>
    Row MakeRow(Packet p, bool inspect)
    {
        var (source, target) = p.Macs;
        return new Row(p.Id, p.Time - firstTime, p.Length, FindName(p.Source), FindName(p.TargetShown),
            p.Source, p.TargetShown, p.Protocol, p.Group, p.Info, p.Vlan, source, target,
            inspect ? new Packet(p.Time, p.Link, p.Length, p.Data, detail: true).Payload : "");
    }

    /// <summary>The line of a packet in the list, with everything filled in.</summary>
    public Row Inspect(Packet p)
    {
        lock (guard) return MakeRow(p, true);
    }

    bool Contains(Packet p, string word) =>
        p.Protocol.Contains(word, StringComparison.OrdinalIgnoreCase) || p.Source.Contains(word) || p.TargetShown.Contains(word)
        || p.Info.Contains(word, StringComparison.OrdinalIgnoreCase)
        || FindName(p.Source).Contains(word, StringComparison.OrdinalIgnoreCase)
        || FindName(p.TargetShown).Contains(word, StringComparison.OrdinalIgnoreCase)
        // Only with a colon, or short words would match by chance.
        || word.Contains(':') && (p.Macs.Source?.Contains(word) == true || p.Macs.Target?.Contains(word) == true);

    /// <summary>The name to show for an address, as on the map.</summary>
    string FindName(string address)
    {
        if (ownName != "" && own.Contains(address)) return ownName;
        // An outside address arrives with the router's MAC, whose name isn't its own.
        if (addresses.TryGetValue(address, out var known) && known is { IsLocal: true, Mac: { } mac } && names.Find(mac) is { } byMac)
            return byMac[0];
        return names.Find(address)?[0] ?? ReverseName(address) ?? address;
    }

    string? ReverseName(string address) => reverse.GetValueOrDefault(address) ?? lookedUp.GetValueOrDefault(address);

    public Packet? GetPacket(long id)
    {
        lock (guard) return packets.Get(id);
    }

    public List<RawPacket> GetSaved()
    {
        lock (guard) return [.. packets.All().Select(p => new RawPacket(p.Time, p.Link, p.Length, p.Data))];
    }

    /// <summary>The latest packets in a row, found by their number at once.</summary>
    sealed class LatestPackets
    {
        readonly List<Packet?> items = [];
        int start;                     // Where the first one that is still kept is.

        public int Count => items.Count - start;

        public void Add(Packet packet) => items.Add(packet);

        public Packet RemoveFirst()
        {
            var packet = items[start]!;
            items[start++] = null;
            if (start > 50_000)        // Not every time, because it moves all the others.
            {
                items.RemoveRange(0, start);
                start = 0;
            }
            return packet;
        }

        public Packet? Get(long id)
        {
            if (Count == 0) return null;
            var index = id - items[start]!.Id;
            return index >= 0 && index < Count ? items[start + (int)index] : null;
        }

        public IEnumerable<Packet> All() => items.Skip(start).Select(p => p!);
    }
}
