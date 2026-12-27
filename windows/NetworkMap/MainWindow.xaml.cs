using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.Windows.Storage.Pickers;
using NetworkMap.Core;

namespace NetworkMap;

public sealed partial class MainWindow : Window
{
    const int MaxRows = 1000;

    readonly Network network = new();
    readonly Source source;
    readonly Lookup lookup;
    readonly ObservableCollection<Row> rows = [];
    readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromMilliseconds(700) };
    readonly DispatcherTimer typing = new() { Interval = TimeSpan.FromMilliseconds(200) };

    Map? map;                          // The latest one.
    int generation = -1;               // Changes when a new capture begins.
    long lastId;
    Choice? choice;                    // Picked on the map.
    long? packetId;                    // The packet shown in the details.
    int? warningId;                    // The warning shown in the details.
    string detailsShown = "", errorShown = "";
    int version;                       // Goes up when the filter or the choice changes.
    bool updating, updateAgain;
    Action? noticeAction;

    public MainWindow(string[] arguments)
    {
        InitializeComponent();
        source = new Source(network);
        lookup = new Lookup(network);
        if (arguments.Contains("--no-lookup")) LookUp.IsChecked = lookup.IsOn = false;
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(Bar);
        AppWindow.SetIcon(Path.Combine(AppContext.BaseDirectory, "NetworkMap.ico"));
        AppWindow.Resize(new Windows.Graphics.SizeInt32(1360, 920));
        Packets.ItemsSource = rows;

        Look.IsDark = Root.ActualTheme == ElementTheme.Dark;
        Root.ActualThemeChanged += (_, _) =>
        {
            Look.IsDark = Root.ActualTheme == ElementTheme.Dark;
            Map.Clear();
            ShowLegend();
            Refilter();
        };
        Map.Chosen += picked => Choose(picked == choice && warningId == null ? null : picked);
        timer.Tick += (_, _) => _ = UpdateAsync();
        typing.Tick += (_, _) =>
        {
            typing.Stop();
            Refilter();
        };
        Closed += (_, _) =>
        {
            timer.Stop();
            source.Dispose();
        };
        WayBox.SelectedIndex = 0;
        WayBox.SelectionChanged += (_, _) => Refilter();
        ShowLegend();
        LoadAdapters();
        ShowDetails();
        timer.Start();

        if (arguments.Contains("--sample")) source.StartSample();
        else if (arguments.FirstOrDefault(a => !a.StartsWith('-')) is { } file) _ = OpenAsync(file);
        else if (!Npcap.IsInstalled) ShowNpcapHint();
        _ = UpdateAsync();
    }

    // Buttons

    void LoadAdapters()
    {
        var chosen = (Adapters.SelectedItem as Adapter)?.Id;
        var all = Adapter.GetAll();
        Adapters.ItemsSource = all;
        Adapters.SelectedItem = all.FirstOrDefault(a => a.Id == chosen) ?? all.FirstOrDefault();
    }

    void OnAdaptersOpened(object sender, object e) => LoadAdapters();

    async void OnStart(object sender, RoutedEventArgs e)
    {
        if (Adapters.SelectedItem is not Adapter adapter) return;
        Notice.IsOpen = false;
        StartButton.IsEnabled = false;
        try
        {
            await Task.Run(() => source.Start(adapter));
            Follow.IsChecked = true;
            if (source.IsBasic) ShowNpcapHint();
        }
        catch (CaptureException error) when (error.NeedsAdmin)
        {
            ShowNotice(InfoBarSeverity.Warning, error.Message, "Restart as administrator", RestartAsAdmin);
        }
        catch (Exception error) when (error is CaptureException or DllNotFoundException)
        {
            ShowNotice(InfoBarSeverity.Error, error.Message);
        }
        StartButton.IsEnabled = true;
        await UpdateAsync();
    }

    void RestartAsAdmin()
    {
        try
        {
            Process.Start(new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = true, Verb = "runas" });
            Close();
        }
        catch (Win32Exception)
        {
            // The person chose No.
        }
    }

    async void OnStop(object sender, RoutedEventArgs e)
    {
        await Task.Run(source.Stop);
        await UpdateAsync();
    }

    async void OnSample(object sender, RoutedEventArgs e)
    {
        Notice.IsOpen = false;
        Follow.IsChecked = true;
        await Task.Run(source.StartSample);
        await UpdateAsync();
    }

    void OnLookUp(object sender, RoutedEventArgs e)
    {
        lookup.IsOn = LookUp.IsChecked == true;
        Refilter();
    }

    async void OnOpen(object sender, RoutedEventArgs e)
    {
        var picker = new FileOpenPicker(AppWindow.Id) { FileTypeFilter = { ".pcapng", ".pcap", ".cap" } };
        if (await picker.PickSingleFileAsync() is { } file) await OpenAsync(file.Path);
    }

    async Task OpenAsync(string path)
    {
        Notice.IsOpen = false;
        Status.Text = $"Reading {Path.GetFileName(path)}.";
        try
        {
            await Task.Run(() => source.Open(path));
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or CaptureFileException)
        {
            ShowNotice(InfoBarSeverity.Error, error.Message);
        }
        await UpdateAsync();
    }

    async void OnSave(object sender, RoutedEventArgs e)
    {
        var picker = new FileSavePicker(AppWindow.Id)
        {
            SuggestedFileName = $"capture-{DateTime.Now:yyyy-MM-dd-HH-mm-ss}",
            FileTypeChoices = { ["Wireshark capture"] = [".pcapng"] },
        };
        if (await picker.PickSaveFileAsync() is not { } file) return;
        try
        {
            await Task.Run(() => source.Save(file.Path));
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            ShowNotice(InfoBarSeverity.Error, error.Message);
        }
    }

    // Messages

    void ShowNotice(InfoBarSeverity severity, string text, string? action = null, Action? run = null)
    {
        (Notice.Severity, Notice.Message, noticeAction) = (severity, text, run);
        NoticeButton.Content = action;
        NoticeButton.Visibility = action == null ? Visibility.Collapsed : Visibility.Visible;
        Notice.IsOpen = true;
    }

    void ShowNpcapHint() => ShowNotice(InfoBarSeverity.Informational,
        "Without Npcap, live captures only show this computer's own IPv4 traffic, and need admin rights. "
        + "Install Npcap, the free capture driver that Wireshark uses, to see other devices too.",
        "Get Npcap", () => _ = Windows.System.Launcher.LaunchUriAsync(new Uri("https://npcap.com/#download")));

    void OnNoticeAction(object sender, RoutedEventArgs e) => noticeAction?.Invoke();

    void OnNoticeClosed(InfoBar sender, InfoBarClosedEventArgs args) => noticeAction = null;

    void ShowLegend()
    {
        Legend.Children.Clear();
        foreach (var (group, name) in Look.Groups)
        {
            Legend.Children.Add(new StackPanel
            {
                Orientation = Orientation.Horizontal, Spacing = 6,
                Children =
                {
                    new Border { Width = 18, Height = 4, CornerRadius = new CornerRadius(2), Background = Look.GroupBrush(group) },
                    new TextBlock { Text = name, FontSize = 12, Foreground = Secondary },
                },
            });
        }
    }

    static Brush Secondary => (Brush)Application.Current.Resources["TextFillColorSecondaryBrush"];

    void ShowStatus()
    {
        var (total, running, seconds) = (network.Total, source.IsRunning, network.Seconds);
        var what = source.Mode switch
        {
            Mode.Live => $"Capturing on {source.Title}.",
            Mode.Sample => "Showing an invented sample network, not yours.",
            Mode.File => $"Showing {source.Title}.",
            Mode.Stopped => $"Stopped. Last source: {source.Title}.",
            _ => "Not capturing.",
        };
        var time = seconds < 60 ? seconds.ToString(seconds < 10 ? "0.0" : "0") + " s" : $"{(int)seconds / 60} min {(int)seconds % 60} s";
        if (total > 0) what += $" {Look.Count(total, "packet")}, {Look.Size(network.TotalBytes)} in {time}.";
        if (source.Dropped > 0) what += $" {Look.Count(source.Dropped, "packet")} missed because the network was too busy.";
        Status.Text = what;
        StartButton.Visibility = running ? Visibility.Collapsed : Visibility.Visible;
        StopButton.Visibility = running ? Visibility.Visible : Visibility.Collapsed;
        Adapters.IsEnabled = !running;
        SaveButton.IsEnabled = total > 0;
        Empty.Visibility = total > 0 ? Visibility.Collapsed : Visibility.Visible;
        if (source.Mode == Mode.Live) EmptyText.Text = "Waiting for the first packet.";
        if (source.Error != errorShown && (errorShown = source.Error) != "") ShowNotice(InfoBarSeverity.Error, errorShown);
    }

    // Updates

    async Task UpdateAsync()
    {
        if (updating)
        {
            updateAgain = true;
            return;
        }
        updating = true;
        do
        {
            updateAgain = false;
            var (asked, now) = (version, network.Generation);
            var restarted = now != generation;
            if (restarted) (choice, warningId, packetId) = (null, null, null);
            var (words, device, peer, after, whole) = (Filter.Text, choice?.Device, choice?.Peer, restarted ? 0 : lastId, source.Mode == Mode.File);
            var way = ChosenWay;
            var (newest, found, latest) = await Task.Run(() => (network.Total, network.GetRows(words, device, peer, after, way: way), network.GetMap(whole)));
            // Start again if something changed in the meantime.
            if (asked != version || now != network.Generation)
            {
                updateAgain = true;
                continue;
            }
            if (restarted)
            {
                generation = now;
                Map.Clear();
                ShowChoice();
            }
            map = latest;
            if (source.Mode != Mode.Sample) lookup.Name(latest.Devices);  // Its addresses are invented.
            Look.IsInspecting = choice != null;
            AddRows(found.Rows, found.More, restarted || after == 0);
            ShowNoPackets(newest);
            lastId = Math.Max(newest, found.Rows.LastOrDefault()?.Id ?? 0);
            Map.Hint = source.Mode != Mode.Live ? ""
                : source.IsOnlyLocal ? "This only shows traffic that\nstays inside this computer."
                : source.OtherCard is { } other ? $"Your internet traffic uses {other},\nnot {source.Title}. Stop, then pick {other}."
                : "No internet traffic yet.\nOpen a website to see it here.";
            Map.Update(latest, choice, whole);
            Hidden.Text = string.Join(", ", new[]
            {
                latest.HiddenLocal > 0 ? Look.Count(latest.HiddenLocal, "quieter device") : "",
                latest.HiddenRemote > 0 ? Look.Count(latest.HiddenRemote, "quieter outside address", "quieter outside addresses") : "",
            }.Where(t => t != ""));
            if (Hidden.Text != "") Hidden.Text = "Not drawn: " + Hidden.Text;
            ShowStatus();
            ShowWarnings(latest.Warnings);
            ShowDetails();
        }
        while (updateAgain);
        updating = false;
    }

    void Refilter()
    {
        version++;
        lastId = 0;
        _ = UpdateAsync();
    }

    // The packet list

    void AddRows(List<Row> found, bool more, bool fresh)
    {
        if (fresh || more)  // Too many to add one by one, so begin again with the newest.
        {
            rows.Clear();
            EarlierButton.Visibility = more ? Visibility.Visible : Visibility.Collapsed;
        }
        foreach (var row in found) rows.Add(row);
        if (Follow.IsChecked != true) return;
        while (rows.Count > MaxRows)
        {
            rows.RemoveAt(0);
            EarlierButton.Visibility = Visibility.Visible;
        }
        if (found.Count > 0) Packets.ScrollIntoView(rows[^1]);
    }

    /// <summary>Which packets of the chosen device to list. A line on the map always shows both ways.</summary>
    Way ChosenWay => choice is not { Peer: null } ? Way.Both
        : WayBox.SelectedIndex switch { 0 => Way.Received, 1 => Way.Sent, _ => Way.Both };

    void ShowNoPackets(long total)
    {
        NoPackets.Visibility = rows.Count == 0 && total > 0 ? Visibility.Visible : Visibility.Collapsed;
        NoPackets.Text = choice != null && Filter.Text == "" && ChosenWay != Way.Both
            ? $"{choice.Label} hasn't {(ChosenWay == Way.Sent ? "sent" : "received")} any packets yet. You can pick the other way above."
            : "No packets match.";
    }

    async void OnEarlier(object sender, RoutedEventArgs e)
    {
        if (rows.Count == 0) return;
        var (asked, first, words, device, peer, way) = (version, rows[0], Filter.Text, choice?.Device, choice?.Peer, ChosenWay);
        var (found, more) = await Task.Run(() => network.GetRows(words, device, peer, before: first.Id, way: way));
        if (asked != version) return;
        Follow.IsChecked = false;
        for (var i = 0; i < found.Count; i++) rows.Insert(i, found[i]);
        EarlierButton.Visibility = more ? Visibility.Visible : Visibility.Collapsed;
        Packets.ScrollIntoView(first, ScrollIntoViewAlignment.Leading);
    }

    void OnFilter(object sender, TextChangedEventArgs e)
    {
        typing.Stop();
        typing.Start();
    }

    void OnFollow(object sender, RoutedEventArgs e)
    {
        if (Follow.IsChecked == true) Refilter();
    }

    // Keep the packets in view while someone is reading them.
    void OnListTouched(object sender, PointerRoutedEventArgs e) => Follow.IsChecked = false;

    void OnPacket(object sender, SelectionChangedEventArgs e)
    {
        if (Packets.SelectedItem is not Row row) return;
        Follow.IsChecked = false;
        packetId = row.Id;
        ShowDetails();
    }

    // Choosing something

    void Choose(Choice? picked, int? warning = null)
    {
        (choice, warningId, packetId) = (picked, warning, null);
        Packets.SelectedItem = null;
        WayBox.SelectedIndex = warning == null ? 0 : 2;  // A warning can be about both ways.
        ShowChoice();
        if (map != null) Map.Update(map, choice, source.Mode == Mode.File);
        ShowDetails();
        Refilter();
    }

    void ShowChoice()
    {
        ChosenButton.Visibility = choice == null ? Visibility.Collapsed : Visibility.Visible;
        WayBox.Visibility = choice is { Peer: null } ? Visibility.Visible : Visibility.Collapsed;
        ChosenButton.Content = choice == null ? null : new TextBlock { Text = "\u2715 " + choice.Label, TextTrimming = TextTrimming.CharacterEllipsis };
        AutomationProperties.SetName(ChosenButton, choice == null ? "" : $"Only {choice.Label}. Show all packets again");
    }

    void OnClearChoice(object sender, RoutedEventArgs e) => Choose(null);

    void OnTab(SelectorBar sender, SelectorBarSelectionChangedEventArgs args)
    {
        var packets = sender.SelectedItem == PacketsTab;
        PacketsPanel.Visibility = packets ? Visibility.Visible : Visibility.Collapsed;
        WarningsPanel.Visibility = packets ? Visibility.Collapsed : Visibility.Visible;
    }

    // Warnings

    public static string KindName(bool isAttack) => isAttack ? "Possible attack or risk" : "Bottleneck";

    public static UIElement LevelMark(bool isSerious) => new StackPanel
    {
        Orientation = Orientation.Horizontal, Spacing = 6, VerticalAlignment = VerticalAlignment.Top,
        Children =
        {
            new Border
            {
                Width = 16, Height = 16, CornerRadius = new CornerRadius(8), Background = isSerious ? Look.Serious : Look.Minor,
                Child = new TextBlock
                {
                    Text = "!", FontSize = 11, FontWeight = Microsoft.UI.Text.FontWeights.Bold, Foreground = isSerious ? Look.OnSerious : Look.OnMinor,
                    HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center,
                },
            },
            new TextBlock { Text = isSerious ? "Serious" : "Worth a look" },
        },
    };

    void ShowWarnings(List<Warning> found)
    {
        var serious = found.Count(w => w.IsSerious);
        WarningsTab.Text = found.Count == 0 ? "Warnings" : $"Warnings ({found.Count}{(serious > 0 ? $", {serious} serious" : "")})";
        NoWarnings.Visibility = found.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        // Replacing the list would take the keyboard focus away, so only do it when it changed.
        if (Warnings.ItemsSource is not List<Warning> shown || !shown.SequenceEqual(found)) Warnings.ItemsSource = found;
    }

    void OnWarning(object sender, ItemClickEventArgs e)
    {
        var warning = (Warning)e.ClickedItem;
        Choose(warning.Device == null ? null : new Choice(warning.Device, warning.Peer,
            Map.LabelOf(warning.Device) + (warning.Peer != null ? $" and {Map.LabelOf(warning.Peer)}" : "")), warning.Id);
    }

    // Details

    void ShowDetails()
    {
        var parts = new List<UIElement>();
        var text = new StringBuilder();  // Tells whether anything changed.
        void Add(string words, string style = "BodyTextBlockStyle", Brush? color = null, string? font = null)
        {
            text.AppendLine(words);
            var block = new TextBlock { Text = words, Style = (Style)Application.Current.Resources[style], TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true };
            if (color != null) block.Foreground = color;
            if (font != null) (block.FontFamily, block.FontSize, block.TextWrapping) = (new FontFamily(font), 11, TextWrapping.NoWrap);
            if (style == "BodyStrongTextBlockStyle") block.Margin = new Thickness(0, 10, 0, 0);
            parts.Add(block);
        }
        void Facts(IEnumerable<(string Name, string? Value)> facts)
        {
            var grid = new Grid { ColumnSpacing = 12, RowSpacing = 2, ColumnDefinitions =
                { new ColumnDefinition { Width = GridLength.Auto, MaxWidth = 150 }, new ColumnDefinition() } };
            foreach (var (name, value) in facts)
            {
                if (string.IsNullOrEmpty(value)) continue;
                text.AppendLine(name + "\t" + value);
                grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                var left = new TextBlock { Text = name, FontSize = 13, Foreground = Secondary, TextWrapping = TextWrapping.Wrap };
                var right = new TextBlock { Text = value, FontSize = 13, TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true };
                Grid.SetRow(left, grid.RowDefinitions.Count - 1);
                Grid.SetRow(right, grid.RowDefinitions.Count - 1);
                Grid.SetColumn(right, 1);
                grid.Children.Add(left);
                grid.Children.Add(right);
            }
            parts.Add(grid);
        }

        if (packetId is { } id) PacketDetails(id, Add, Facts);
        else if (warningId is { } number && map?.Warnings.FirstOrDefault(w => w.Id == number) is { } warning)
        {
            Add(warning.Title, "SubtitleTextBlockStyle");
            parts.Add(LevelMark(warning.IsSerious));
            Add("What was seen", "BodyStrongTextBlockStyle");
            Add(warning.Seen);
            Add($"From {warning.First:0.0} s to {warning.Last:0.0} s.", color: Secondary);
            Add("What to do", "BodyStrongTextBlockStyle");
            Add(warning.Advice);
            var show = new Button { Content = "Show the packets", Margin = new Thickness(0, 10, 0, 0) };
            show.Click += (_, _) => Tabs.SelectedItem = PacketsTab;
            parts.Add(show);
        }
        else if (choice is { Peer: { } peer } both && Map.Links.FirstOrDefault(l => l.A == both.Device && l.B == peer) is { } link)
        {
            Add(both.Label, "SubtitleTextBlockStyle");
            Facts([
                ("From " + Map.LabelOf(link.A), $"{Look.Size(link.Bytes[0])} in {Look.Count(link.Packets[0], "packet")}"),
                ("From " + Map.LabelOf(link.B), $"{Look.Size(link.Bytes[1])} in {Look.Count(link.Packets[1], "packet")}"),
                ("Goes through", link.Via == null ? null : Map.LabelOf(link.Via))]);
            Add("Protocols", "BodyStrongTextBlockStyle");
            Facts(link.TopProtocols.Select(p => (p, (string?)Look.Size(link.ProtocolBytes[p]))));
        }
        else if (choice is { Peer: null } one && Map.Find(one.Device) is { } device)
        {
            DeviceDetails(device, Add, Facts, parts);
        }
        else if (choice == null)
        {
            Add("Click a device to list every packet it received, with MAC addresses, VLAN and payload. Click a packet to read what it carries, or a line to see what two devices send each other.", color: Secondary);
        }
        if (parts.Count == 0 || text.ToString() == detailsShown) return;
        var same = detailsShown.Split('\n')[0] == text.ToString().Split('\n')[0];
        detailsShown = text.ToString();
        Details.Children.Clear();
        foreach (var part in parts) Details.Children.Add(part);
        if (!same) DetailsScroll.ChangeView(null, 0, null, true);
    }

    delegate void AddText(string words, string style = "BodyTextBlockStyle", Brush? color = null, string? font = null);

    void DeviceDetails(Device device, AddText add, Action<IEnumerable<(string, string?)>> facts, List<UIElement> parts)
    {
        add(device.Label, "SubtitleTextBlockStyle");
        var extra = device.Addresses.Count - 8;
        facts([
            ("Addresses", string.Join(", ", device.Addresses.Take(8)) + (extra > 0 ? $" and {extra} more" : "")),
            ("MAC", device.Mac),
            ("VLAN", device.Vlans.Count > 0 ? string.Join(", ", device.Vlans)
                : device.Kind is DeviceKind.Remote or DeviceKind.Everyone ? null : "None seen"),
            ("Name from", device.IsLookedUp ? "a DNS lookup of the address. It can be the hosting company instead of the site." : null),
            ("Also seen as", string.Join(", ", device.Names.Where(n => n != device.Label))),
            ("Sent", Look.Size(device.Sent)),
            ("Received", Look.Size(device.Received)),
            ("Packets", device.Packets.ToString("N0"))]);
        var warnings = map!.Warnings.Where(w => w.Device == device.Id || w.Peer == device.Id).ToList();
        if (warnings.Count > 0) add("Warnings", "BodyStrongTextBlockStyle");
        foreach (var warning in warnings)
        {
            parts.Add(LevelMark(warning.IsSerious));
            add(warning.Title);
        }
        var links = Map.Links.Where(l => l.A == device.Id || l.B == device.Id).ToList();
        if (links.Count == 0) return;
        add("Talks to", "BodyStrongTextBlockStyle");
        facts(links.Select(l => (Map.LabelOf(l.A == device.Id ? l.B : l.A),
            (string?)$"{Look.Size(l.Total)}, {string.Join(", ", l.TopProtocols.Take(3))}")));
    }

    void PacketDetails(long id, AddText add, Action<IEnumerable<(string, string?)>> facts)
    {
        if (network.GetPacket(id) is not { } packet)
        {
            add("That packet is no longer kept. Only the latest ones are.");
            return;
        }
        var full = new Packet(packet.Time, packet.Link, packet.Length, packet.Data, detail: true);
        add($"Packet {id}: {packet.Protocol}", "SubtitleTextBlockStyle");
        add(full.Info);
        var row = network.Inspect(packet);
        static string Endpoint(string name, string address) => name == address ? name : $"{name} ({address})";
        facts([
            ("From", Endpoint(row.Source, row.SourceAddress)), ("From MAC", row.SourceMac ?? "Not recorded"),
            ("To", Endpoint(row.Target, row.TargetAddress)), ("To MAC", row.TargetMac ?? "Not recorded"),
            ("VLAN", row.Vlan == "" ? "None (no tag)" : row.Vlan),
            ("Time", DateTime.UnixEpoch.AddSeconds(packet.Time).ToLocalTime().ToString("G")), ("Size", $"{packet.Length} bytes")]);
        // What it carries comes first, because that is what most people want to know.
        foreach (var layer in full.Layers!.Where(l => l.Title == "Payload"))
        {
            add(layer.Title, "BodyStrongTextBlockStyle");
            facts(layer.Fields.Where(f => f.Name != "Text").Select(f => (f.Name, (string?)f.Value)));
            foreach (var (name, value) in layer.Fields) if (name == "Text") add(value);
        }
        foreach (var layer in full.Layers!.Where(l => l.Title != "Payload"))
        {
            add(layer.Title, "BodyStrongTextBlockStyle");
            facts(layer.Fields.Select(f => (f.Name, (string?)f.Value)));
        }
        add("Raw bytes", "BodyStrongTextBlockStyle");
        var shown = packet.Data.AsSpan(0, Math.Min(4096, packet.Data.Length));
        add(HexDump(shown), font: "Consolas");
        if (shown.Length < packet.Data.Length) add($"The first {shown.Length} of {packet.Data.Length} bytes.", color: Secondary);
    }

    static string HexDump(ReadOnlySpan<byte> data)
    {
        var dump = new StringBuilder();
        for (var at = 0; at < data.Length; at += 8)
        {
            var part = data[at..Math.Min(at + 8, data.Length)];
            var (hex, text) = (new StringBuilder(), new StringBuilder());
            foreach (var value in part)
            {
                hex.Append(value.ToString("x2")).Append(' ');
                text.Append(value is >= 32 and < 127 ? (char)value : '.');
            }
            dump.Append(at.ToString("x4")).Append("  ").Append(hex.ToString().PadRight(24)).Append(' ').Append(text).Append('\n');
        }
        return dump.ToString().TrimEnd('\n');
    }
}
