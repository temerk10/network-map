using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;
using NetworkMap.Core;
using Windows.UI;

namespace NetworkMap;

/// <summary>Colors and texts that several parts of the window share.</summary>
public static class Look
{
    public static readonly (string Group, string Name)[] Groups =
    [
        (Protocols.Web, "Web"),
        (Protocols.Services, "Network services (DNS, DHCP, ping)"),
        (Protocols.Remote, "Remote login and file sharing"),
        (Protocols.Other, "Everything else"),
    ];

    static readonly Dictionary<string, (SolidColorBrush Light, SolidColorBrush Dark)> Brushes = new()
    {
        [Protocols.Web] = (Brush(0x257DE0), Brush(0x338CED)),
        [Protocols.Services] = (Brush(0xF47230), Brush(0xE76624)),
        [Protocols.Remote] = (Brush(0x00B894), Brush(0x00A888)),
        [Protocols.Other] = (Brush(0x8A8F98), Brush(0x868B94)),
    };

    public static readonly SolidColorBrush Serious = Brush(0xDC3C3D), Minor = Brush(0xFBB315),
        OnSerious = new(Colors.White), OnMinor = Brush(0x191919);

    /// <summary>Whether the window is dark, which it keeps up to date.</summary>
    public static bool IsDark { get; set; }

    public static SolidColorBrush GroupBrush(string group) => IsDark ? Brushes[group].Dark : Brushes[group].Light;

    /// <summary>Whether something is chosen, so the list also shows MACs and what each packet carries.</summary>
    public static bool IsInspecting { get; set; }

    public static Visibility IfInspecting(string? text) =>
        IsInspecting && !string.IsNullOrEmpty(text) ? Visibility.Visible : Visibility.Collapsed;

    public static string InfoTip(string info, string payload) => payload == "" ? info : info + "\n" + payload;

    static SolidColorBrush Brush(int rgb) => new(Color.FromArgb(255, (byte)(rgb >> 16), (byte)(rgb >> 8), (byte)rgb));

    public static string Size(double bytes)
    {
        string[] units = ["bytes", "KB", "MB", "GB", "TB"];
        var unit = 0;
        for (; bytes >= 1000 && unit < units.Length - 1; unit++) bytes /= 1000;
        return bytes.ToString(unit > 0 && bytes < 100 ? "0.0" : "0") + " " + units[unit];
    }

    public static string Count(long number, string word, string? many = null) =>
        $"{number:N0} {(number == 1 ? word : many ?? word + "s")}";

    public static string Seconds(double time) => time.ToString("0.000");

    /// <summary>The end of a site's name says the most, so cut the start of those.</summary>
    public static string ShortLabel(Device device, int most) =>
        device.Kind == DeviceKind.Remote && device.Names.Count > 0 && device.Label.Length > most
            ? "\u2026" + device.Label[^(most - 1)..] : Short(device.Label, most);

    public static string Short(string text, int most) => text.Length > most ? text[..(most - 1)] + "\u2026" : text;
}
