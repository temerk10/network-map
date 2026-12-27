// Prints what the Windows engine makes of capture files, for compare_engines.py.
// Usage: NetworkMap.Check MANIFEST.json   (a list of {file, own, speed, router, mac, filters, looked_up})
using System.Text.Json;
using NetworkMap.Core;

using var manifest = JsonDocument.Parse(File.ReadAllText(args[0]));
var results = new List<object>();
foreach (var item in manifest.RootElement.EnumerateArray())
{
    var network = new Network();
    var own = item.GetProperty("own").EnumerateArray().Select(o => o.GetString()!).ToList();
    network.Reset(own, own.Count > 0 ? "me" : "", item.GetProperty("speed").GetDouble(),
        item.GetProperty("router").EnumerateArray().Select(a => a.GetString()!), item.GetProperty("mac").GetString());
    foreach (var name in item.GetProperty("looked_up").EnumerateObject()) network.SetLookedUp(name.Name, name.Value.GetString()!);
    var path = item.GetProperty("file").GetString()!;
    string? error = null;
    try
    {
        using var stream = File.OpenRead(path);
        foreach (var raw in CaptureFile.Read(stream)) network.Add(new Packet(raw.Time, raw.Link, raw.Length, raw.Data));
    }
    catch (CaptureFileException problem)
    {
        error = problem.Message;
    }

    // Saving and opening again must not change anything.
    var saved = new MemoryStream();
    CaptureFile.Write(saved, network.GetSaved());
    saved.Position = 0;
    var same = CaptureFile.Read(saved).Zip(network.GetSaved()).All(p => p.First.Data.AsSpan().SequenceEqual(p.Second.Data)
        && p.First.Length == p.Second.Length && Math.Abs(p.First.Time - p.Second.Time) < 1e-5);

    results.Add(new
    {
        error,
        saved = same,
        total = network.Total,
        bytes = network.TotalBytes,
        maps = new[] { false, true }.Select(byTotal => ShowMap(network.GetMap(byTotal))),
        rows = item.GetProperty("filters").EnumerateArray().Select(f =>
            ShowRows(network.GetRows(f[0].GetString()!, f[1].GetString(), f[2].GetString(), way: Enum.Parse<Way>(f[3].GetString()!)))),
        packets = network.GetSaved().Take(3000).Select(ShowPacket),
    });
}
Console.OutputEncoding = new System.Text.UTF8Encoding(false);
Console.WriteLine(JsonSerializer.Serialize(results));

static object ShowMap(Map map) => new
{
    devices = map.Devices.OrderBy(d => d.Id, StringComparer.Ordinal).Select(d => new object?[]
        { d.Id, d.Kind.ToString().ToLowerInvariant(), d.Mac, d.Gateway, d.Label, d.Note, d.Addresses.Take(8), d.Names, d.Sent, d.Received, d.Packets, d.Warning, d.IsLookedUp, d.Vlans }),
    links = map.Links.OrderBy(l => l.Key, StringComparer.Ordinal).Select(l => new object?[]
        { l.A, l.B, l.Via, l.Bytes, l.Packets, l.Group, l.TopProtocols }),
    hidden = new[] { map.HiddenLocal, map.HiddenRemote },
    warnings = map.Warnings.OrderBy(w => w.Id).Select(w => new object?[]
        { w.IsAttack, w.IsSerious, w.Title, w.Seen, w.Advice, w.Device, w.Peer }),
};

static object ShowRows((List<Row> Rows, bool More) found) => new
{
    more = found.More,
    rows = found.Rows.Select(r => new object?[] { r.Id, r.Length, r.Source, r.Target, r.SourceAddress, r.TargetAddress, r.Protocol, r.Group, r.Info, r.Vlan, r.SourceMac, r.TargetMac, r.Payload }),
};

static object ShowPacket(RawPacket raw)
{
    var p = new Packet(raw.Time, raw.Link, raw.Length, raw.Data, detail: true);
    return new object?[]
    {
        p.Source, p.Target, p.TargetShown, p.SourceMac, p.TargetMac, p.SourcePort, p.TargetPort, p.Protocol, p.Info,
        p.Names.Select(n => new[] { n.Key, n.Name }), p.Reverse.Select(n => new[] { n.Address, n.Name }), p.Size, p.ClearLogin, p.Vlans, p.Payload,
        p.Layers!.Select(l => new object[] { l.Title, l.Fields.Select(f => new[] { f.Name, f.Value }) }),
    };
}
