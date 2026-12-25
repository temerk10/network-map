using System.IO.Compression;
using NetworkMap.Core;

namespace NetworkMap;

public enum Mode { Idle, Live, Sample, File, Stopped }

/// <summary>Feeds packets into the network from a card, a file or the invented sample.</summary>
public sealed class Source(Network network) : IDisposable
{
    Capture? capture;
    CancellationTokenSource? sample;

    public Mode Mode { get; private set; }
    public string Title { get; private set; } = "";
    public string Error { get; private set; } = "";
    /// <summary>The name of the card that this computer uses for the internet, if it is another one.</summary>
    public string? OtherCard { get; private set; }
    public bool IsOnlyLocal { get; private set; }
    public bool IsBasic { get; private set; }
    public long Dropped => capture?.Dropped ?? 0;
    public bool IsRunning => Mode is Mode.Live or Mode.Sample;

    public void Start(Adapter adapter)
    {
        Stop();
        var opened = Capture.Open(adapter);
        var all = Adapter.GetAll();
        var own = all.SelectMany(a => a.Addresses);
        OtherCard = all.FirstOrDefault(a => a.IsInternet && a.Id != adapter.Id)?.Name;
        IsOnlyLocal = adapter.IsLoopback;
        network.Reset(own, Environment.MachineName.ToLowerInvariant(), adapter.Speed,
            adapter.Routers, adapter.FindRouterMac());
        (capture, Mode, Title, Error, IsBasic) = (opened, Mode.Live, adapter.Name, "", opened is BasicCapture);
        opened.Failed += message =>
        {
            if (capture == opened) (Mode, Error) = (Mode.Stopped, message);
        };
        opened.Start(network.Add);
    }

    /// <summary>Plays the recorded sample at its own speed, and again when it ends.</summary>
    public void StartSample()
    {
        Stop();
        network.Reset(["192.168.10.20"], "admin-laptop");
        (Mode, Title, Error) = (Mode.Sample, "Invented sample network", "");
        var stop = sample = new CancellationTokenSource();
        _ = Task.Run(async () =>
        {
            var packets = ReadSample();
            while (true)
            {
                var began = DateTime.UtcNow;
                foreach (var raw in packets)
                {
                    var due = began + TimeSpan.FromSeconds(raw.Time - packets[0].Time);
                    if (due - DateTime.UtcNow is { Ticks: > 0 } wait) await Task.Delay(wait, stop.Token);
                    stop.Token.ThrowIfCancellationRequested();
                    network.Add(new Packet((due - DateTime.UnixEpoch).TotalSeconds, raw.Link, raw.Length, raw.Data));
                }
                network.Reset(["192.168.10.20"], "admin-laptop");
            }
        }, stop.Token);
    }

    static List<RawPacket> ReadSample()
    {
        using var packed = typeof(Source).Assembly.GetManifestResourceStream("Sample.pcapng.gz")!;
        using var stream = new GZipStream(packed, CompressionMode.Decompress);
        return [.. CaptureFile.Read(stream)];
    }

    /// <summary>Opens a saved capture. Refuses other files before anything is cleared.</summary>
    public void Open(string path)
    {
        using var stream = new BufferedStream(File.OpenRead(path), 1 << 16);
        var packets = CaptureFile.Read(stream);
        Stop();
        network.Reset();
        (Mode, Title, Error) = (Mode.File, Path.GetFileName(path), "");
        try
        {
            foreach (var raw in packets) network.Add(new Packet(raw.Time, raw.Link, raw.Length, raw.Data));
        }
        catch (CaptureFileException error)
        {
            Error = error.Message + " Showing the part that could be read.";
        }
    }

    public void Save(string path)
    {
        using var stream = File.Create(path);
        CaptureFile.Write(stream, network.GetSaved());
    }

    public void Stop()
    {
        sample?.Cancel();
        sample = null;
        capture?.Dispose();
        capture = null;
        if (IsRunning) Mode = Mode.Stopped;
    }

    public void Dispose() => Stop();
}
