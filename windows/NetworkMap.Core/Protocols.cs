using System.Text;

namespace NetworkMap.Core;

/// <summary>Names for ports, protocols and message types, and the four color groups.</summary>
public static class Protocols
{
    public const string Web = "web", Services = "services", Remote = "remote", Other = "other";

    public static string GroupOf(string protocol) => protocol switch
    {
        "HTTP" or "HTTPS" or "Proxy" or "QUIC" or "TLS" => Web,
        "ARP" or "DHCP" or "DHCPv6" or "DNS" or "ICMP" or "ICMPv6" or "IGMP" or "LLDP" or
            "LLMNR" or "NTP" or "NetBIOS" or "SSDP" or "STP" or "mDNS" => Services,
        "Cockpit" or "FTP" or "NFS" or "RDP" or "SMB" or "SSH" or "TFTP" or "Telnet" or "VNC" or
            "WinRM" or "rsync" => Remote,
        _ => Other,
    };

    public static readonly (int Bit, string Name)[] TcpFlags =
        [(2, "SYN"), (16, "ACK"), (1, "FIN"), (4, "RST"), (8, "PSH"), (32, "URG")];

    public static string? PortName(int port) => port switch
    {
        20 => "FTP",
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        53 => "DNS",
        67 => "DHCP",
        68 => "DHCP",
        69 => "TFTP",
        80 => "HTTP",
        88 => "Kerberos",
        110 => "POP3",
        111 => "RPC",
        123 => "NTP",
        137 => "NetBIOS",
        138 => "NetBIOS",
        139 => "SMB",
        143 => "IMAP",
        161 => "SNMP",
        162 => "SNMP",
        389 => "LDAP",
        443 => "HTTPS",
        445 => "SMB",
        465 => "SMTP",
        514 => "Syslog",
        546 => "DHCPv6",
        547 => "DHCPv6",
        587 => "SMTP",
        631 => "Printing",
        636 => "LDAPS",
        873 => "rsync",
        993 => "IMAPS",
        995 => "POP3S",
        1433 => "SQL Server",
        1521 => "Oracle DB",
        1900 => "SSDP",
        2049 => "NFS",
        3128 => "Proxy",
        3306 => "MySQL",
        3389 => "RDP",
        5353 => "mDNS",
        5355 => "LLMNR",
        5432 => "PostgreSQL",
        5900 => "VNC",
        5985 => "WinRM",
        5986 => "WinRM",
        6379 => "Redis",
        8080 => "HTTP",
        8443 => "HTTPS",
        9090 => "Cockpit",
        9100 => "Printing",
        _ => null,
    };

    public static string? IpName(int number) => number switch
    {
        1 => "ICMP",
        2 => "IGMP",
        6 => "TCP",
        17 => "UDP",
        47 => "GRE",
        50 => "ESP",
        51 => "AH",
        58 => "ICMPv6",
        89 => "OSPF",
        112 => "VRRP",
        132 => "SCTP",
        _ => null,
    };

    public static string DnsType(int kind) => kind switch
    {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        _ => kind.ToString(),
    };

    public static string DnsError(int code) => code switch
    {
        1 => "bad request",
        2 => "server failure",
        3 => "no such name",
        5 => "refused",
        _ => "error",
    };

    public static string? DhcpType(int? kind) => kind switch
    {
        1 => "Discover",
        2 => "Offer",
        3 => "Request",
        4 => "Decline",
        5 => "ACK",
        6 => "NAK",
        7 => "Release",
        8 => "Inform",
        _ => null,
    };

    public static string? IcmpName(int number, int type) => (number, type) switch
    {
        (1, 0) => "Ping reply",
        (1, 3) => "Destination unreachable",
        (1, 5) => "Redirect",
        (1, 8) => "Ping request",
        (1, 11) => "Time exceeded",
        (58, 1) => "Destination unreachable",
        (58, 2) => "Packet too big",
        (58, 3) => "Time exceeded",
        (58, 128) => "Ping request",
        (58, 129) => "Ping reply",
        (58, 133) => "Router solicitation",
        (58, 134) => "Router advertisement",
        (58, 135) => "Neighbor solicitation",
        (58, 136) => "Neighbor advertisement",
        (58, 143) => "Multicast listener report",
        _ => null,
    };

    static readonly byte[][] HttpStarts = [.. new[]
    {
        "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "HTTP/1.",
    }.Select(Encoding.ASCII.GetBytes)];

    public static bool IsHttp(ReadOnlySpan<byte> data)
    {
        foreach (var start in HttpStarts) if (data.StartsWith(start)) return true;
        return false;
    }
}
