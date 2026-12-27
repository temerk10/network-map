using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Markup;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using NetworkMap.Core;
using Windows.Foundation;
using Windows.UI.ViewManagement;
using Path = Microsoft.UI.Xaml.Shapes.Path;

namespace NetworkMap;

/// <summary>What is picked on the map: a device, or the link between two.</summary>
public sealed record Choice(string Device, string? Peer, string Label);

/// <summary>Draws the devices, the lines between them, and packets moving along the lines.</summary>
public sealed partial class MapView : Canvas
{
    const int MaxDots = 160;

    static readonly Dictionary<DeviceKind, string> Pictures = new()
    {
        [DeviceKind.Self] = "M-9,-7 h18 v11 h-18 z M-4,8 h8 M0,4 v4",
        [DeviceKind.Device] = "M-7,-8 h14 v16 h-14 z M-3,4 h6 M-3,-4 h6 M-3,0 h6",
        [DeviceKind.Remote] = "M-6,6 a4.5,4.5 0 0 1 -0.6,-8.9 a6.2,6.2 0 0 1 11.9,-1 a5,5 0 0 1 0.7,9.9 z",
        [DeviceKind.Router] = "M-11,0 h22 v7 h-22 z M-6,0 v-7 M6,0 v-7 M-6,3.5 h0.1 M-2,3.5 h0.1 M4,3.5 h3",
        [DeviceKind.Everyone] = "M-4,2 a5.6,5.6 0 0 1 0,-8 M4,2 a5.6,5.6 0 0 0 0,-8 M-7.5,5 a10.4,10.4 0 0 1 0,-14 M7.5,5 a10.4,10.4 0 0 0 0,-14 M0,-2 v11",
    };

    sealed class Node
    {
        public required Device Device;
        public required Button Button;
        public required TextBlock Label, Note;
        public required Border Badge;
        public double Radius;
        public Point? At;
        public Point To;
    }

    sealed class Line
    {
        public required Link Link;
        public required Path Seen, Hit;
        public required PathFigure SeenFigure, HitFigure;
        public (Point From, Point Bend, Point To)[] Curves = [];
        public double Rate;
    }

    sealed record Dot(Line Line, int Way, Ellipse Shape, double Start, double Time);

    readonly Dictionary<string, Node> nodes = [];
    readonly Dictionary<string, Line> lines = [];
    readonly List<string> order = [];      // Keeps devices in the same order while they are on the map.
    readonly List<Dot> dots = [];
    readonly Canvas lineLayer = new(), dotLayer = new() { IsHitTestVisible = false }, nodeLayer = new();
    readonly TextBlock inside = Heading("Your network"), outside = Heading("Internet and other networks");
    readonly TextBlock hint = new() { Visibility = Visibility.Collapsed, TextAlignment = TextAlignment.Center };
    readonly System.Diagnostics.Stopwatch clock = System.Diagnostics.Stopwatch.StartNew();
    readonly bool animate = new UISettings().AnimationsEnabled;
    Choice? chosen;
    double lastFrame, lastUpdate;

    public event Action<Choice>? Chosen;

    /// <summary>What to say while there is nothing outside your network to show.</summary>
    public string Hint { set => hint.Text = value; }

    public MapView()
    {
        foreach (var child in new UIElement[] { inside, outside, hint, lineLayer, dotLayer, nodeLayer }) Children.Add(child);
        SizeChanged += (_, _) =>
        {
            Clip = new RectangleGeometry { Rect = new Rect(0, 0, ActualWidth, ActualHeight) };
            Arrange();
        };
        Loaded += (_, _) => CompositionTarget.Rendering += OnFrame;
        Unloaded += (_, _) => CompositionTarget.Rendering -= OnFrame;
    }

    static TextBlock Heading(string text) => new()
        { Text = text, Visibility = Visibility.Collapsed, Style = (Style)Application.Current.Resources["BodyStrongTextBlockStyle"] };

    static Brush Theme(string name) => (Brush)Application.Current.Resources[name];

    public string LabelOf(string id) => nodes.TryGetValue(id, out var node) ? node.Device.Label : id;

    public Device? Find(string id) => nodes.GetValueOrDefault(id)?.Device;

    public IEnumerable<Link> Links => lines.Values.Select(l => l.Link);

    /// <summary>Start again, for a new capture or a change of theme.</summary>
    public void Clear()
    {
        nodes.Clear();
        lines.Clear();
        order.Clear();
        dots.Clear();
        lineLayer.Children.Clear();
        dotLayer.Children.Clear();
        nodeLayer.Children.Clear();
        inside.Visibility = outside.Visibility = hint.Visibility = Visibility.Collapsed;
    }

    /// <summary>Show the latest map. whole is true for a saved file, where nothing moves.</summary>
    public void Update(Map map, Choice? choice, bool whole)
    {
        chosen = choice;
        var now = clock.Elapsed.TotalSeconds;
        var seconds = Math.Max(0.2, now - lastUpdate);
        lastUpdate = now;

        var current = map.Devices.ToDictionary(d => d.Id);
        foreach (var (id, node) in nodes.ToList())
            if (!current.TryGetValue(id, out var device) || device.Kind != node.Device.Kind) Remove(id, node);
        order.RemoveAll(id => !current.ContainsKey(id));
        foreach (var device in map.Devices)
        {
            if (!nodes.TryGetValue(device.Id, out var node)) nodes[device.Id] = node = MakeNode(device);
            if (!order.Contains(device.Id)) order.Add(device.Id);
            UpdateNode(node, device);
        }

        var drawn = map.Links.ToDictionary(l => l.Key);
        foreach (var (key, line) in lines.ToList())
        {
            if (drawn.ContainsKey(key)) continue;
            lineLayer.Children.Remove(line.Seen);
            lineLayer.Children.Remove(line.Hit);
            lines.Remove(key);
        }
        foreach (var link in map.Links)
        {
            if (!lines.TryGetValue(link.Key, out var line)) lines[link.Key] = line = MakeLine(link);
            UpdateLine(line, link, seconds, whole);
        }
        Arrange();
    }

    // Devices

    Node MakeNode(Device device)
    {
        var radius = device.Kind == DeviceKind.Router ? 23 : 17;
        var picture = (Path)XamlReader.Load(
            "<Path xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' Data='" + Pictures[device.Kind] + "'/>");
        picture.Stroke = Theme("TextFillColorPrimaryBrush");
        picture.StrokeThickness = 1.6;
        picture.StrokeStartLineCap = picture.StrokeEndLineCap = PenLineCap.Round;
        // The pictures are drawn around the middle of the circle.
        SetLeft(picture, radius);
        SetTop(picture, radius);
        var button = new Button
        {
            Style = (Style)Application.Current.Resources["DeviceButton"], Width = radius * 2, Height = radius * 2,
            Content = new Canvas { Width = radius * 2, Height = radius * 2, Children = { picture } },
        };
        var badge = new Border
        {
            Width = 18, Height = 18, CornerRadius = new CornerRadius(9), IsHitTestVisible = false,
            Child = new TextBlock { Text = "!", FontSize = 12, FontWeight = Microsoft.UI.Text.FontWeights.Bold,
                HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center },
        };
        AutomationProperties.SetAccessibilityView(badge.Child, Microsoft.UI.Xaml.Automation.Peers.AccessibilityView.Raw);
        var node = new Node
        {
            Device = device, Button = button, Badge = badge, Radius = radius,
            Label = new TextBlock { FontSize = 13, IsHitTestVisible = false },
            Note = new TextBlock { FontSize = 11, IsHitTestVisible = false, Foreground = Theme("TextFillColorSecondaryBrush") },
        };
        button.Click += (_, _) => Chosen?.Invoke(new Choice(node.Device.Id, null, node.Device.Label));
        foreach (var part in new UIElement[] { node.Label, node.Note, button, badge }) nodeLayer.Children.Add(part);
        return node;
    }

    void Remove(string id, Node node)
    {
        foreach (var part in new UIElement[] { node.Label, node.Note, node.Button, node.Badge }) nodeLayer.Children.Remove(part);
        nodes.Remove(id);
    }

    void UpdateNode(Node node, Device device)
    {
        node.Device = device;
        node.Label.Text = Look.ShortLabel(device, 28);
        node.Note.Text = Look.Short(device.Note, 34);
        var picked = chosen != null && (chosen.Device == device.Id || chosen.Peer == device.Id);
        node.Button.Background = Theme("SolidBackgroundFillColorQuarternaryBrush");
        node.Button.BorderBrush = Theme(picked || device.Kind == DeviceKind.Self ? "AccentFillColorDefaultBrush" : "TextFillColorSecondaryBrush");
        node.Badge.Visibility = device.Warning > 0 ? Visibility.Visible : Visibility.Collapsed;
        node.Badge.Background = device.Warning == 2 ? Look.Serious : Look.Minor;
        ((TextBlock)node.Badge.Child).Foreground = device.Warning == 2 ? Look.OnSerious : Look.OnMinor;
        AutomationProperties.SetName(node.Button, string.Join(", ",
            new[] { device.Label, device.Note, device.Warning > 0 ? "has a warning" : "" }.Where(t => t != "")));
        ToolTipService.SetToolTip(node.Button,
            $"{device.Label}\n{(device.Vlans.Count > 0 ? $"VLAN {string.Join(", ", device.Vlans)}\n" : "")}Sent {Look.Size(device.Sent)}, received {Look.Size(device.Received)}");
    }

    /// <summary>Decide where everything goes: your network left, the router in the middle, the rest right.</summary>
    void Arrange()
    {
        double width = ActualWidth, height = ActualHeight;
        if (width < 50 || height < 50) return;
        double top = 48, bottom = height - 44, middle = width / 2, center = (top + bottom) / 2;
        var reach = Math.Min(width * 0.27, 420);
        var shown = order.Select(id => nodes[id]).ToList();

        void Column(int side, params DeviceKind[] kinds)
        {
            var group = shown.Where(n => kinds.Contains(n.Device.Kind)).ToList();
            var step = Math.Min(64, (bottom - top) / Math.Max(1, group.Count));
            for (var i = 0; i < group.Count; i++)
            {
                var y = center + (i - (group.Count - 1) / 2.0) * step;
                var bend = 1 - Math.Pow((y - center) / ((bottom - top) / 2), 2);
                group[i].To = new Point(middle + side * (reach + bend * 70), y);
                var scale = Math.Min(1, step / 38);
                group[i].Button.Width = group[i].Button.Height = group[i].Radius * 2;
                group[i].Button.RenderTransformOrigin = new Point(0.5, 0.5);
                group[i].Button.RenderTransform = new ScaleTransform { ScaleX = scale, ScaleY = scale };
            }
        }
        Column(-1, DeviceKind.Self, DeviceKind.Device);
        Column(1, DeviceKind.Remote);
        var routers = shown.Where(n => n.Device.Kind == DeviceKind.Router).ToList();
        for (var i = 0; i < routers.Count; i++)
            routers[i].To = new Point(middle, center + (i - (routers.Count - 1) / 2.0) * 100 - (height > 380 ? 20 : 45));
        foreach (var node in shown.Where(n => n.Device.Kind == DeviceKind.Everyone)) node.To = new Point(middle, bottom - 42);
        foreach (var node in shown)
        {
            node.At ??= node.To;
            node.Label.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
            node.Note.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
            Place(node);
        }

        PlaceHeading(inside, middle - reach - 35, shown.Count > 0);
        var anyOutside = shown.Any(n => n.Device.Kind == DeviceKind.Remote);
        PlaceHeading(outside, middle + reach + 35, anyOutside);
        PlaceHeading(hint, middle + reach + 35, !anyOutside && shown.Count > 0 && hint.Text != "", center - 20);
        hint.Foreground = Theme("TextFillColorSecondaryBrush");
        foreach (var line in lines.Values) Draw(line);
    }

    static void PlaceHeading(TextBlock heading, double x, bool visible, double y = 10)
    {
        heading.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
        heading.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
        SetLeft(heading, x - heading.DesiredSize.Width / 2);
        SetTop(heading, y);
    }

    static void Place(Node node)
    {
        var (x, y, r) = (node.At!.Value.X, node.At.Value.Y, node.Radius);
        SetLeft(node.Button, x - r);
        SetTop(node.Button, y - r);
        SetLeft(node.Badge, x + r * 0.72 - 9);
        SetTop(node.Badge, y - r * 0.72 - 9);
        Size label = node.Label.DesiredSize, note = node.Note.DesiredSize;
        if (node.Device.Kind is DeviceKind.Router or DeviceKind.Everyone)
        {
            SetLeft(node.Label, x - label.Width / 2);
            SetTop(node.Label, y + r + 2);
            SetLeft(node.Note, x - note.Width / 2);
            SetTop(node.Note, y + r + 18);
            return;
        }
        var right = node.Device.Kind == DeviceKind.Remote;
        SetLeft(node.Label, right ? x + r + 8 : x - r - 8 - label.Width);
        SetTop(node.Label, y - (node.Note.Text == "" ? label.Height / 2 : label.Height - 1));
        SetLeft(node.Note, right ? x + r + 8 : x - r - 8 - note.Width);
        SetTop(node.Note, y);
    }

    // Lines

    Line MakeLine(Link link)
    {
        static (Path, PathFigure) Make(Brush brush)
        {
            var figure = new PathFigure();
            var path = new Path { Stroke = brush, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round,
                Data = new PathGeometry { Figures = { figure } } };
            return (path, figure);
        }
        var (seen, seenFigure) = Make(Look.GroupBrush(link.Group));
        var (hit, hitFigure) = Make(new SolidColorBrush(Microsoft.UI.Colors.Transparent));
        seen.IsHitTestVisible = false;
        hit.StrokeThickness = 14;
        var line = new Line { Link = link, Seen = seen, Hit = hit, SeenFigure = seenFigure, HitFigure = hitFigure };
        hit.Tapped += (_, _) => Chosen?.Invoke(new Choice(line.Link.A, line.Link.B, $"{LabelOf(line.Link.A)} and {LabelOf(line.Link.B)}"));
        hit.PointerEntered += (_, _) => seen.Opacity = 1;
        hit.PointerExited += (_, _) => seen.Opacity = LineOpacity(line);
        lineLayer.Children.Add(seen);
        lineLayer.Children.Add(hit);
        return line;
    }

    bool wholeFile;

    double LineOpacity(Line line) =>
        chosen != null && chosen.Device == line.Link.A && chosen.Peer == line.Link.B ? 1 : wholeFile || line.Rate > 1 ? 0.6 : 0.22;

    void UpdateLine(Line line, Link link, double seconds, bool whole)
    {
        wholeFile = whole;
        var old = line.Link;
        if (old != link)
        {
            line.Rate = line.Rate * 0.6 + Math.Max(0, link.Total - old.Total) / seconds * 0.4;
            for (var way = 0; way < 2 && !whole && animate; way++)
                for (var i = Math.Min(3, link.Packets[way] - old.Packets[way]); i > 0 && dots.Count < MaxDots; i--)
                    AddDot(line, link, way);
        }
        line.Link = link;
        var amount = whole ? link.Total / 1000.0 : line.Rate / 100;
        line.Seen.Stroke = Look.GroupBrush(link.Group);
        line.Seen.StrokeThickness = 1.5 + Math.Min(5, Math.Log10(1 + amount) * 1.6);
        line.Seen.Opacity = LineOpacity(line);
        ToolTipService.SetToolTip(line.Hit, $"{LabelOf(link.A)} and {LabelOf(link.B)}\n{string.Join(", ", link.TopProtocols)}\n"
            + Look.Size(link.Total) + " in all" + (whole ? "" : $", {Look.Size(line.Rate)}/s now"));
    }

    /// <summary>Each line is one or two curves: straight there, or by way of the router.</summary>
    void Draw(Line line)
    {
        if (nodes[line.Link.A].At is not { } a || nodes[line.Link.B].At is not { } b) return;
        if (line.Link.Via != null && nodes[line.Link.Via].At is { } via)
        {
            line.Curves = [(a, new Point((a.X + via.X) / 2, a.Y), via), (via, new Point((via.X + b.X) / 2, b.Y), b)];
        }
        else
        {
            var middle = ActualWidth / 2;
            var sameSide = (a.X - middle) * (b.X - middle) > 0 && Math.Abs(a.X - b.X) < 120;
            var pull = sameSide ? Math.Sign(middle - a.X) * (30 + Math.Min(110, Math.Abs(a.Y - b.Y) * 0.45)) : 0;
            line.Curves = [(a, new Point((a.X + b.X) / 2 + pull, (a.Y + b.Y) / 2), b)];
        }
        foreach (var figure in new[] { line.SeenFigure, line.HitFigure })
        {
            figure.StartPoint = a;
            figure.Segments.Clear();
            foreach (var (_, bend, to) in line.Curves) figure.Segments.Add(new QuadraticBezierSegment { Point1 = bend, Point2 = to });
        }
    }

    // Movement

    void AddDot(Line line, Link link, int way)
    {
        var shape = new Ellipse { Width = 9, Height = 9, Fill = Look.GroupBrush(link.Group), Visibility = Visibility.Collapsed };
        dotLayer.Children.Add(shape);
        dots.Add(new Dot(line, way, shape, clock.Elapsed.TotalSeconds + Random.Shared.NextDouble() * 0.7, link.Via != null ? 1.3 : 0.9));
    }

    void OnFrame(object? sender, object e)
    {
        var now = clock.Elapsed.TotalSeconds;
        var ease = animate ? 1 - Math.Exp(-(now - lastFrame) / 0.15) : 1;
        lastFrame = now;
        var moved = false;
        foreach (var node in nodes.Values)
        {
            if (node.At is not { } at || at == node.To) continue;
            var next = new Point(at.X + (node.To.X - at.X) * ease, at.Y + (node.To.Y - at.Y) * ease);
            node.At = Math.Abs(node.To.X - next.X) + Math.Abs(node.To.Y - next.Y) < 0.2 ? node.To : next;
            Place(node);
            moved = true;
        }
        if (moved) foreach (var line in lines.Values) Draw(line);

        for (var i = dots.Count - 1; i >= 0; i--)
        {
            var dot = dots[i];
            var part = (now - dot.Start) / dot.Time;
            if (part >= 1 || !lines.ContainsValue(dot.Line))
            {
                dotLayer.Children.Remove(dot.Shape);
                dots.RemoveAt(i);
                continue;
            }
            if (part < 0) continue;
            if (dot.Way == 1) part = 1 - part;
            var curves = dot.Line.Curves;
            if (curves.Length == 0) continue;
            var index = Math.Min(curves.Length - 1, (int)(part * curves.Length));
            double t = part * curves.Length - index, u = 1 - t;
            var (from, bend, to) = curves[index];
            SetLeft(dot.Shape, u * u * from.X + 2 * u * t * bend.X + t * t * to.X - 4.5);
            SetTop(dot.Shape, u * u * from.Y + 2 * u * t * bend.Y + t * t * to.Y - 4.5);
            dot.Shape.Visibility = Visibility.Visible;
        }
    }
}
