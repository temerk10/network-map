namespace NetworkMap.Core;

/// <summary>What to do about each kind of warning. {src} and {dst} become names.</summary>
public static class Advice
{
    public static string For(string rule) => rule switch
    {
        "scan" => "Find out who uses {src}. If it isn't a security or inventory tool you know, disconnect "
            + "it and check it for malware.",
        "sweep" => "Monitoring and inventory tools do this too. If {src} doesn't run one, disconnect it "
            + "and check it for malware.",
        "login" => "Look at the login log on {dst} for failed passwords. If they aren't yours, block "
            + "{src}, allow only key logins, and consider fail2ban. Scripts that connect again and "
            + "again look the same.",
        "flood" => "Turn on SYN cookies on {dst} (net.ipv4.tcp_syncookies=1) and limit new connections in "
            + "the firewall. A flood from outside is best stopped by your internet provider.",
        "arp" => "Look both cards up on your switch or router to see which one is wrong. A failover pair "
            + "or a replaced network card can also cause this.",
        "dhcp" => "If you don't run two on purpose, find the extra one. It is often a home router plugged "
            + "in by mistake, but it can redirect everyone's traffic.",
        "clear" => "Anyone who can see this traffic can read the password. Use SSH, SFTP or HTTPS instead, "
            + "and change passwords that were sent this way.",
        "names" => "Data can be smuggled out inside name lookups. Check which program on {src} looks these "
            + "up. Some antivirus and tracking services also do this.",
        "resent" => "Packets are getting lost on the way. Check the cable, the switch port for errors, or "
            + "the Wi-Fi signal, and whether a link in between is full.",
        "buffer" => "{src} receives faster than its program can read. Check its processor, memory and disk, "
            + "for example with top and iostat.",
        "slow" => "Compare with ping. If ping is slow too, the network path is the problem. If not, {dst} "
            + "is probably overloaded.",
        "slow-dns" => "Slow name lookups make everything feel slow. Try another DNS server, or check how busy "
            + "{dst} is.",
        "silent" => "Check that the service is running on {dst} and that a firewall isn't dropping the "
            + "traffic.",
        "full" => "The network card is close to its limit. Move large copies to a quieter time, limit "
            + "their speed, or use a faster link.",
        "storm" => "This often means a loop: two switches joined by two cables. Unplug recent changes, and "
            + "turn on spanning tree on the switches.",
        _ => "",
    };
}
