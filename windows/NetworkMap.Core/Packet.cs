using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Text;

namespace NetworkMap.Core;

/// <summary>One part of a packet, as shown in its details.</summary>
public sealed record Layer(string Title, List<(string Name, string Value)> Fields);

/// <summary>One decoded packet. The same rules as packets.py in the Linux version.</summary>
public sealed class Packet
{
    public const string Everyone = "*";  // Stands for broadcast and multicast destinations.

    public long Id;
    public double Time;
    public int Link;
    public int Length;                   // On the network. Data can be shorter.
    public byte[] Data;

    public string Source = "", Target = "", TargetShown = "";
    public string? SourceMac, TargetMac;
    public int? SourcePort, TargetPort;
    public string Protocol = "Unknown", Info = "";
    public List<(string Key, string Name)> Names = [];  // Learned from this packet.
    public List<(string Address, string Name)> Reverse = [];  // The same, from someone looking up an address.
    public List<Layer>? Layers;
    public int[] Vlans = [];             // Outermost first. There is rarely more than one.
    public string Payload = "";          // What it carries, in words. Only with detail.

    // What the checks in Watcher need.
    public bool IsArp, ArpRequest, DhcpServer, TargetIsLocal;
    public string? ArpTarget, ClearLogin;
    public byte? Flags;
    public uint Sequence;
    public int Window, Size;             // Size is the TCP data, also when not all of it was stored.
    public (int Number, bool Reply, string Name)? Dns;

    public string Group => Protocols.GroupOf(Protocol);

    public string Vlan => string.Join(", ", Vlans);

    /// <summary>The network cards on the packet itself. In SourceMac, ARP can claim another one.</summary>
    public (string? Source, string? Target) Macs =>
        Link == 1 && Data.Length >= 12 ? (Mac(Data.AsSpan(6, 6)), Mac(Data.AsSpan(0, 6))) : (SourceMac, TargetMac);

    public Packet(double time, int link, int length, byte[] data, bool detail = false)
    {
        (Time, Link, Length, Data) = (time, link, length, data);
        if (detail) Layers = [];
        try
        {
            DecodeLink(data);
        }
        catch (Exception error) when (error is IndexOutOfRangeException or ArgumentOutOfRangeException or FormatException)
        {
            // Cut short or damaged. Keep whatever was worked out before that.
            Info = (Info + " (incomplete packet)").Trim();
        }
        if (TargetShown == "") TargetShown = Target;
    }

    void AddLayer(string title, params (string, object)[] fields) => Layers?.Add(new Layer(title,
        fields.Select(f => (f.Item1, Convert.ToString(f.Item2, CultureInfo.InvariantCulture) ?? "")).ToList()));

    // Reading bytes. Part() stops at the end of the data instead of failing.

    static int U16(ReadOnlySpan<byte> data, int at) => BinaryPrimitives.ReadUInt16BigEndian(data[at..]);
    static uint U32(ReadOnlySpan<byte> data, int at) => BinaryPrimitives.ReadUInt32BigEndian(data[at..]);

    static ReadOnlySpan<byte> Part(ReadOnlySpan<byte> data, int start, int end = int.MaxValue)
    {
        end = Math.Min(end, data.Length);
        return start >= end ? default : data[start..end];
    }

    static void Need(ReadOnlySpan<byte> data, int size)
    {
        if (data.Length < size) throw new FormatException("cut short");
    }

    static string Mac(ReadOnlySpan<byte> raw)
    {
        var text = new StringBuilder(17);
        foreach (var value in raw) text.Append(text.Length > 0 ? ":" : "").Append(value.ToString("x2"));
        return text.ToString();
    }

    static string Ip4(ReadOnlySpan<byte> raw) => $"{raw[0]}.{raw[1]}.{raw[2]}.{raw[3]}";

    static string Ip6(ReadOnlySpan<byte> raw) => new IPAddress(raw).ToString();

    /// <summary>Turn bytes from the network into text that is safe to show.</summary>
    public static string Clean(ReadOnlySpan<byte> raw)
    {
        var text = new StringBuilder();
        foreach (var rune in Encoding.UTF8.GetString(raw).EnumerateRunes()) text.Append(IsHidden(rune) ? "\uFFFD" : rune.ToString());
        return text.ToString();
    }

    static bool IsHidden(Rune rune) => Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format
        or UnicodeCategory.Surrogate or UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned
        or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator
        || Rune.GetUnicodeCategory(rune) == UnicodeCategory.SpaceSeparator && rune.Value != ' ';

    /// <summary>Like Clean, but keeps the lines apart.</summary>
    static List<string> Readable(ReadOnlySpan<byte> raw) =>
        [.. Encoding.UTF8.GetString(raw).Replace("\r\n", "\n").Replace('\t', ' ').EnumerateRunes()
            .Select(r => r.Value == '\n' || !IsHidden(r) && r.Value != 0xFFFD ? r.ToString() : Dot)];

    const string Dot = "\u00B7";
    const int MaxText = 2000;            // How much of a payload to show as text.

    /// <summary>Say in plain words what a TCP or UDP packet carries, with the text if there is any.</summary>
    void DescribePayload(ReadOnlySpan<byte> data)
    {
        if (Layers == null) return;
        var text = Readable(Part(data, 0, MaxText));
        var isWeb = Protocols.IsHttp(data);
        // Text formats often have a few other bytes around them, such as a length in front.
        var isText = !data.IsEmpty && text.Count(c => c == Dot) * 5 <= text.Count;
        if (isWeb && !isText)            // A picture, for example, but what comes before it is text.
        {
            var head = Part(data, 0, MaxText);
            var stop = head.IndexOf("\r\n\r\n"u8);
            (text, isText) = (Readable(stop < 0 ? head : head[..stop]), true);
        }
        var what = "";
        if (data.IsEmpty) Payload = Flags != null ? "Nothing. It only manages the connection." : "Nothing";
        else if (Flags != null && data[0] is 20 or 21 or 22 && data.Length > 1 && data[1] == 3)
            (Payload, isText) = ("Sets up or ends encryption", false);
        else if (Protocol is "HTTPS" or "TLS" or "QUIC" or "SSH" or "IMAPS" or "POP3S" or "LDAPS" && !isWeb && !data.StartsWith("SSH-"u8))
            (Payload, isText) = ("Encrypted. Only the two ends can read it.", false);
        else if (Protocol is "DNS" or "mDNS" or "LLMNR" or "DHCP") (Payload, isText) = (Protocol + " message", false);
        else if (ClearLogin != null) Payload = "Readable text from a login that isn't encrypted";
        else if (isText)
        {
            var line = string.Join(" ", string.Concat(text).Replace(Dot, " ").Split([' ', '\n'], StringSplitOptions.RemoveEmptyEntries))
                .EnumerateRunes().Select(r => r.ToString()).ToList();
            Payload = "Text: " + string.Concat(line.Take(100)) + (line.Count > 100 ? "\u2026" : "");
            what = "Readable text";
        }
        else Payload = "Binary data, not readable as text";
        var fields = new List<(string, object)> { ("What it is", what == "" ? Payload : what), ("Size", $"{data.Length} bytes") };
        if (isText) fields.Add(("Text", string.Concat(text)));
        AddLayer("Payload", [.. fields]);
    }

    // Decoding, from the outside in

    void DecodeLink(ReadOnlySpan<byte> data)
    {
        switch (Link)
        {
            case 1:  // Ethernet
                Need(data, 14);
                (TargetMac, SourceMac) = (Mac(data[..6]), Mac(data[6..12]));
                Source = SourceMac;
                Target = (data[0] & 1) != 0 ? Everyone : TargetMac;
                TargetShown = TargetMac;
                var kind = U16(data, 12);
                AddLayer("Ethernet", ("From", SourceMac), ("To", TargetMac), ("Type", $"0x{kind:x4}"));
                DecodeType(kind, data[14..]);
                break;
            case 113 or 276:  // Linux "any" captures
                Need(data, Link == 113 ? 16 : 20);
                var size = Link == 113 ? data[5] : data[11];
                var raw = Link == 113 ? data[6..14] : data[12..20];
                var type = U16(data, Link == 113 ? 14 : 0);
                if (size == 6) SourceMac = Source = Mac(raw[..6]);
                AddLayer("Linux capture", ("From", SourceMac ?? "not recorded"), ("Type", $"0x{type:x4}"));
                DecodeType(type, data[(Link == 113 ? 16 : 20)..]);
                break;
            case 12 or 14 or 101 or 228 or 229:  // No link header, just IP
                Need(data, 1);
                DecodeType(data[0] >> 4 == 6 ? 0x86DD : 0x0800, data);
                break;
            case 0 or 108:  // BSD, macOS and Npcap loopback
                Need(data, 5);
                DecodeType(data[4] >> 4 == 6 ? 0x86DD : 0x0800, data[4..]);
                break;
            default:
                Info = $"Link type {Link} isn't supported";
                break;
        }
    }

    void DecodeType(int kind, ReadOnlySpan<byte> data)
    {
        while (kind is 0x8100 or 0x88A8)
        {
            var tag = U16(data, 0);
            kind = U16(data, 2);
            data = data[4..];
            if ((tag & 0xFFF) != 0) Vlans = [.. Vlans, tag & 0xFFF];  // 0 means that it only has a priority.
            AddLayer("VLAN tag", ("VLAN", tag & 0xFFF), ("Priority", tag >> 13));
        }
        if (kind == 0x0800) DecodeIp4(data);
        else if (kind == 0x86DD) DecodeIp6(data);
        else if (kind == 0x0806) DecodeArp(data);
        else if (kind == 0x88CC) (Protocol, Info) = ("LLDP", "Switch or device announcement");
        else if (kind < 0x600 && data.StartsWith("BB"u8)) (Protocol, Info) = ("STP", "Switch loop protection");
        else (Protocol, Info) = ("Ethernet", kind >= 0x600 ? $"Type 0x{kind:x4}" : $"{kind} bytes");
    }

    void DecodeArp(ReadOnlySpan<byte> data)
    {
        (Protocol, IsArp) = ("ARP", true);
        Need(data, 28);
        var operation = U16(data, 6);
        string senderMac = Mac(data[8..14]), sender = Ip4(data[14..18]), target = Ip4(data[24..28]);
        (ArpRequest, ArpTarget) = (operation == 1, target);
        if (sender != "0.0.0.0") (Source, SourceMac) = (sender, senderMac);
        if (operation == 1)
        {
            Info = $"Who has {target}? Tell {sender}";
        }
        else
        {
            Info = $"{sender} is at {senderMac}";
            if (Target != Everyone) Target = TargetShown = target;
        }
        AddLayer("ARP", ("Operation", operation switch { 1 => "Request", 2 => "Reply", _ => operation }),
            ("Sender", $"{sender} ({senderMac})"), ("Looking for", target));
    }

    void SetAddresses(string source, string target, bool multicast)
    {
        (Source, TargetShown) = (source, target);
        Target = multicast || TargetMac == "ff:ff:ff:ff:ff:ff" ? Everyone : target;
    }

    void DecodeIp4(ReadOnlySpan<byte> data)
    {
        Need(data, 20);
        int size = (data[0] & 15) * 4, total = U16(data, 2), number = data[9];
        if (data[0] >> 4 != 4 || size < 20) throw new FormatException("not IPv4");
        SetAddresses(Ip4(data[12..16]), Ip4(data[16..20]),
            data[16] is >= 224 and <= 239 || U32(data, 16) == uint.MaxValue);
        AddLayer("IPv4", ("From", Source), ("To", TargetShown), ("Time to live", data[8]),
            ("Protocol", Protocols.IpName(number) ?? (object)number), ("Length", total),
            ("Identification", U16(data, 4)));
        // A length of 0 means the card splits this packet later, so use what is there.
        var payload = total >= size ? Part(data, size, total) : Part(data, size);
        if ((U16(data, 6) & 0x1FFF) != 0)
        {
            (Protocol, Info) = (Protocols.IpName(number) ?? "IP", "Later part of a split packet");
            return;
        }
        Size = total != 0 ? Math.Max(0, total - size) : payload.Length;
        DecodeTransport(number, payload);
    }

    void DecodeIp6(ReadOnlySpan<byte> data)
    {
        Need(data, 40);
        if (data[0] >> 4 != 6) throw new FormatException("not IPv6");
        int total = U16(data, 4), number = data[6];
        SetAddresses(Ip6(data[8..24]), Ip6(data[24..40]), data[24] == 0xFF);
        var payload = total != 0 ? Part(data, 40, 40 + total) : data[40..];
        var split = false;
        var headers = 0;
        while (number is 0 or 43 or 44 or 60)
        {
            Need(payload, 8);
            var size = 8;
            if (number == 44) split = U16(payload, 2) >> 3 != 0;
            else size = (payload[1] + 1) * 8;
            headers += size;
            number = payload[0];
            payload = Part(payload, size);
        }
        AddLayer("IPv6", ("From", Source), ("To", TargetShown), ("Hop limit", data[7]),
            ("Protocol", Protocols.IpName(number) ?? (object)number), ("Length", total));
        if (split)
        {
            (Protocol, Info) = (Protocols.IpName(number) ?? "IP", "Later part of a split packet");
            return;
        }
        Size = total != 0 ? Math.Max(0, total - headers) : payload.Length;
        DecodeTransport(number, payload);
    }

    void DecodeTransport(int number, ReadOnlySpan<byte> data)
    {
        Protocol = Protocols.IpName(number) ?? $"IP {number}";
        if (number == 6) DecodeTcp(data);
        else if (number == 17) DecodeUdp(data);
        else if (number is 1 or 58)
        {
            Need(data, 4);
            Info = Protocols.IcmpName(number, data[0]) ?? $"Type {data[0]}";
            AddLayer(Protocol, ("Message", Info), ("Type", data[0]), ("Code", data[1]));
        }
        else if (number == 2) Info = "Multicast group membership";
    }

    /// <summary>Name the service. The lower port is nearly always the server's.</summary>
    string? PortName(int source, int target) =>
        Protocols.PortName(Math.Min(source, target)) ?? Protocols.PortName(Math.Max(source, target));

    void DecodeTcp(ReadOnlySpan<byte> data)
    {
        Need(data, 20);
        int source = U16(data, 0), target = U16(data, 2), size = (data[12] >> 4) * 4;
        (SourcePort, TargetPort) = (source, target);
        if (size < 20) throw new FormatException("bad TCP header");
        var flags = data[13];
        var payload = Part(data, size);
        (Flags, Sequence, Window, Size) = (flags, U32(data, 4), U16(data, 14), Math.Max(0, Size - size));
        Protocol = PortName(source, target) ?? "TCP";
        var names = string.Join(" ", Protocols.TcpFlags.Where(f => (flags & f.Bit) != 0).Select(f => f.Name));
        AddLayer("TCP", ("From port", source), ("To port", target), ("Flags", names == "" ? "none" : names),
            ("Sequence", Sequence), ("Acknowledgment", U32(data, 8)), ("Window", Window),
            ("Data", $"{payload.Length} bytes"));
        Info = (flags & 4) != 0 ? "Connection refused or reset"
            : (flags & 2) != 0 ? (flags & 16) != 0 ? "Connection accepted" : "Opens a connection"
            : (flags & 1) != 0 ? "Closes the connection"
            : payload.Length > 0 ? $"{payload.Length} bytes of data" : "Acknowledges data";
        Info += $", {source} \u2192 {target}";
        try
        {
            if (!payload.IsEmpty) DecodeTcpData(payload, source, target);
        }
        finally                          // Also when that was cut short.
        {
            DescribePayload(payload);
        }
    }

    void DecodeTcpData(ReadOnlySpan<byte> payload, int source, int target)
    {
        if (payload[0] == 22 && payload.Length > 1 && payload[1] == 3) DecodeTls(payload);
        else if (Protocols.IsHttp(payload)) DecodeHttp(payload);
        else if (payload.StartsWith("SSH-"u8))
        {
            Protocol = "SSH";
            var line = Part(payload, 0, 80);
            var end = line.IndexOfAny((byte)'\r', (byte)'\n');
            Info = "Says hello: " + Clean(end < 0 ? line : line[..end]);
        }
        else if ((source == 53 || target == 53) && payload.Length > 2) DecodeDns(payload[2..]);
        else if (target == 21 && payload.Length >= 5 && Encoding.Latin1.GetString(payload[..5]).ToUpperInvariant() == "PASS ")
            (Info, ClearLogin) = ("Sends a password", "FTP");
        else if (source == 23 && payload.IndexOf("assword:"u8) >= 0)
            (Info, ClearLogin) = ("Asks for a password", "Telnet");
    }

    void DecodeUdp(ReadOnlySpan<byte> data)
    {
        Need(data, 8);
        int source = U16(data, 0), target = U16(data, 2);
        (SourcePort, TargetPort) = (source, target);
        var payload = data[8..];
        Protocol = PortName(source, target) ?? "UDP";
        if (Protocol == "HTTPS") Protocol = "QUIC";
        Info = $"{payload.Length} bytes of data, {source} \u2192 {target}";
        AddLayer("UDP", ("From port", source), ("To port", target), ("Length", U16(data, 4)));
        try
        {
            if (Protocol is "DNS" or "mDNS" or "LLMNR") DecodeDns(payload);
            else if (Protocol == "DHCP") DecodeDhcp(payload);
        }
        finally
        {
            DescribePayload(payload);
        }
    }

    void DecodeTls(ReadOnlySpan<byte> data)
    {
        if (Protocol == "TCP") Protocol = "TLS";
        if (data.Length < 44 || data[5] != 1)
        {
            if (data.Length > 5 && data[5] == 2) Info = "Server answers the secure connection";
            return;
        }
        Info = "Starts a secure connection";
        var offset = 43;
        offset += 1 + data[offset];            // session
        offset += 2 + U16(data, offset);       // ciphers
        offset += 1 + data[offset];            // compression
        var end = Math.Min(data.Length, offset + 2 + U16(data, offset));
        offset += 2;
        while (offset + 4 <= end)
        {
            int kind = U16(data, offset), size = U16(data, offset + 2);
            if (kind == 0 && size > 5)
            {
                var length = U16(data, offset + 7);
                var name = Clean(Part(data, offset + 9, offset + 9 + length));
                Info = "Starts a secure connection to " + name;
                if (Target != Everyone) Names.Add((Target, name));
                AddLayer("TLS", ("Message", "Client hello"), ("Server name", name));
                return;
            }
            offset += 4 + size;
        }
    }

    void DecodeHttp(ReadOnlySpan<byte> data)
    {
        if (Protocol == "TCP") Protocol = "HTTP";
        var reply = data.StartsWith("HTTP/"u8);
        var head = Part(data, 0, 4096);
        var stop = head.IndexOf("\r\n\r\n"u8);
        if (stop >= 0) head = head[..stop];
        var fields = new List<(string, object)>();
        for (var first = true; ; first = false)
        {
            var end = head.IndexOf("\r\n"u8);
            var line = end < 0 ? head : head[..end];
            if (first)
            {
                Info = Clean(Part(line, 0, 200));
                fields.Add(("First line", Info));
            }
            else
            {
                var colon = line.IndexOf((byte)':');
                var raw = colon < 0 ? line : line[..colon];
                var value = (colon < 0 ? default : line[(colon + 1)..]).Trim(" \t\n\r\v\f"u8);
                fields.Add((Clean(raw), Clean(value)));
                var name = Encoding.Latin1.GetString(raw).ToLowerInvariant();
                if (name == "authorization" && Encoding.Latin1.GetString(Part(value, 0, 6)).ToLowerInvariant() == "basic ")
                    ClearLogin = "HTTP";
                if (name == "host" && !reply)
                {
                    var host = Clean(value).Split(':')[0];
                    if (host != "" && Target != Everyone && !(host.Replace(".", "") is { Length: > 0 } digits && digits.All(char.IsDigit)))
                        Names.Add((Target, host));
                }
            }
            if (end < 0) break;
            head = head[(end + 2)..];
        }
        AddLayer("HTTP", [.. fields]);
    }

    static (string Name, int After) DnsName(ReadOnlySpan<byte> data, int offset)
    {
        var labels = new List<string>();
        var after = 0;
        for (var i = 0; i < 128; i++)  // Enough for any real name; stops pointer loops.
        {
            int size = data[offset];
            if (size == 0) return (string.Join(".", labels), after != 0 ? after : offset + 1);
            if (size >= 0xC0)
            {
                if (after == 0) after = offset + 2;
                offset = U16(data, offset) & 0x3FFF;
            }
            else
            {
                labels.Add(Clean(Part(data, offset + 1, offset + 1 + size)));
                offset += 1 + size;
            }
        }
        throw new FormatException("bad name");
    }

    /// <summary>Turn 4.3.2.1.in-addr.arpa, or the long ip6.arpa form, back into an address.</summary>
    static string? LookedUpAddress(string name)
    {
        var parts = name.ToLowerInvariant().Split('.');
        if (parts is [.. var four, "in-addr", "arpa"] && four.Length == 4)
        {
            var raw = new byte[4];
            for (var i = 0; i < 4; i++) if (!byte.TryParse(four[3 - i], NumberStyles.None, CultureInfo.InvariantCulture, out raw[i])) return null;
            return Ip4(raw);
        }
        if (parts is [.. var digits, "ip6", "arpa"] && digits.Length == 32 && digits.All(d => d.Length == 1 && char.IsAsciiHexDigit(d[0])))
            return Ip6(Convert.FromHexString(string.Concat(digits.Reverse())));
        return null;
    }

    void DecodeDns(ReadOnlySpan<byte> data)
    {
        Need(data, 12);
        int number = U16(data, 0), flags = U16(data, 2), questions = U16(data, 4), answers = U16(data, 6);
        var reply = (flags & 0x8000) != 0;
        var offset = 12;
        var asked = new List<(string Name, string Kind)>();
        for (var i = 0; i < questions; i++)
        {
            (var name, offset) = DnsName(data, offset);
            asked.Add((name, Protocols.DnsType(U16(data, offset))));
            offset += 4;
        }
        if (Protocol == "DNS" && asked.Count > 0) Dns = (number, reply, asked[0].Name);
        if (!reply) Info = asked.Count > 0 ? $"Asks for {asked[0].Name} ({asked[0].Kind})" : "Question";
        else if ((flags & 15) != 0)
            Info = $"Answer for {(asked.Count > 0 ? asked[0].Name : "?")}: {Protocols.DnsError(flags & 15)}";
        else Info = "Answer" + (asked.Count > 0 ? " for " + asked[0].Name : "");

        var found = new List<(string Name, string Kind, string Text)>();
        for (var i = 0; i < (reply ? answers : 0); i++)
        {
            (var name, offset) = DnsName(data, offset);
            int kind = U16(data, offset), size = U16(data, offset + 8);
            offset += 10;
            Need(data, offset + size);
            var value = data.Slice(offset, size);
            string text;
            if (kind == 1 && size == 4 || kind == 28 && size == 16)
            {
                text = kind == 1 ? Ip4(value) : Ip6(value);
                // Use the name that was asked for, not the alias it led to.
                Names.Add((text, asked.Count > 0 ? asked[0].Name : name));
            }
            else if (kind is 2 or 5 or 12)
            {
                text = DnsName(data, offset).Name;
                if (kind == 12 && text != "" && LookedUpAddress(name) is { } address) Reverse.Add((address, text));
            }
            else text = $"{size} bytes";
            found.Add((name, Protocols.DnsType(kind), text));
            offset += size;
        }
        if (found.Count > 0 && (flags & 15) == 0) Info += ": " + string.Join(", ", found.Take(3).Select(f => f.Text));
        AddLayer(Protocol, [("Message", reply ? "Answer" : "Question"),
            .. asked.Select(a => ("Asked for", (object)$"{a.Name} ({a.Kind})")),
            .. found.Select(f => (f.Name, (object)$"{f.Kind} {f.Text}"))]);
    }

    void DecodeDhcp(ReadOnlySpan<byte> data)
    {
        Need(data, 240);
        string client = Mac(data[28..34]), given = Ip4(data[16..20]), name = "";
        int? kind = null;
        var offset = 240;
        while (offset + 1 < data.Length && data[offset] != 255)
        {
            if (data[offset] == 0)
            {
                offset++;
                continue;
            }
            int code = data[offset], size = data[offset + 1];
            var value = Part(data, offset + 2, offset + 2 + size);
            if (code == 53 && value.Length > 0) kind = value[0];
            else if (code == 12) name = Clean(value);
            offset += 2 + size;
        }
        var fromServer = data[0] == 2;
        Info = Protocols.DhcpType(kind) ?? "Message";
        if (fromServer && given != "0.0.0.0") Info += $": gives {given} to {client}";
        else if (name != "") Info += " from " + name;
        DhcpServer = fromServer && kind is (2 or 5);
        if (name != "" && data[0] == 1) Names.Add((client, name));
        if (Source == "0.0.0.0" && SourceMac != null) Source = SourceMac;  // It has no address yet.
        AddLayer("DHCP", ("Message", Protocols.DhcpType(kind) ?? "Unknown"), ("Client", client),
            ("Address given", given), ("Client name", name == "" ? "not given" : name));
    }
}
