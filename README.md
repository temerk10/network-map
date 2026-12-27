# Network map

A small network analyzer in the spirit of Wireshark that draws the traffic as a live map. Each device on your network is on the left, the outside addresses it talks to are on the right, and packets move along the lines between them. It is a separate program, not a version of Wireshark, and it opens and saves the same capture files.

![A map of devices connected through a router to websites. A database server is chosen, and the packets it received are listed below with their MAC addresses, VLAN and text](docs/network_map.png)

*The picture shows the invented sample network that comes with it, with staged problems.*

**What it covers:** Linux networking, packet capture, DNS, DHCP, ARP, VLANs and spotting common attacks.

**How it was built:** I vibe coded this with Claude Code. I decide what the tool should do, and the AI writes most of the code.

There are two packages, on the [Releases page](https://github.com/temerk10/network-map/releases):

| | File | Needs |
|---|---|---|
| **Linux** | `network-map-linux.zip` | Python 3.6 or newer |
| **Windows** | `NetworkMap.exe` | 64-bit Windows 10 (1809) or newer |

## Linux

Unzip it, then run this in its folder:

```
./start.sh
```

It asks for your password, because reading from a network card needs admin rights, and then opens in your browser. If it says "Permission denied", run `bash start.sh`. There is nothing else to install.

## Windows

Double-click `NetworkMap.exe`. There is nothing to install, and it is a WinUI 3 app with its own window instead of a browser page.

![The Windows app in dark mode, showing the same map and warnings](docs/windows.png)

- **First start:** Windows may say it "protected your PC", because the app isn't signed with a paid certificate. Choose **More info**, then **Run anyway**.
- **Capturing:** install [Npcap](https://npcap.com/#download), the free driver that Wireshark uses. If you have Wireshark, you probably have it already.
- **Without Npcap:** it still captures, but it needs admin rights, and only sees this computer's own IPv4 traffic.

## What it does

- **Map:** shows who talks to whom, by way of which router. The router your computer uses is always there, and others appear once they pass traffic on. Thicker lines carry more traffic, and colors show the kind.
- **Names:** devices and sites are named from the traffic itself (DHCP, DNS and secure connection requests). Outside addresses that are still nameless are looked up with DNS. See below.
- **Warnings:** points out possible attacks and bottlenecks, says what was seen, and suggests what to do. See below.
- **Details:** click a device, a line or a packet. A packet shows who sent it, both MAC addresses, its VLAN, what it carries, each layer and its raw bytes.
- **Packet inspection:** click a device to list every packet it received, with MAC addresses, VLAN and payload. See below.
- **Filter:** type words such as `dns` or `192.168.1.5`, `port:443` for a port, `vlan:10` for a VLAN, part of a MAC address such as `0a:0c`, or `-arp` to leave something out. Every word has to match.
- **Capture files:** opens `.pcap` and `.pcapng` files from Wireshark or tcpdump, and saves `.pcapng` files that Wireshark can open.

## Inspecting packets

Click a device on the map. The list below then shows the packets it received, and the menu above the list switches to those it sent, or both. Click a packet to see everything about it.

| | What you see |
|---|---|
| **MAC addresses** | The network cards that the packet came from and went to |
| **VLAN** | The number on the packet's tag, or several if one VLAN is inside another. The device's own details list every VLAN it was seen on. |
| **Payload** | What the packet carries, in plain words: its text if it is readable, or that it is encrypted, binary or empty |
| **Layers and raw bytes** | Every part of the packet, for a closer look |

To find packets, filter by VLAN with `vlan:10`, or by part of a MAC address such as `0a:0c`. Encrypted payloads can't be read, and VLANs only show if the packets have a tag. See "Good to know" below.

## Names from DNS

Often the traffic doesn't say what an outside address is, for example when the connection was already open or the site's name is hidden. Then the tool asks your DNS server, the same one your other programs use.

- **What you get:** the name the address is registered under. That is often the hosting company, such as `server-12.example-cloud.net`, instead of the site. Some addresses have no name at all, and stay a number. Names from the traffic always come first.
- **What is sent:** one question for each nameless outside address on the map. Your DNS server sees those addresses, and so can the owner of an address. Nothing else in the tool sends anything.
- **Turning it off:** clear **Look up names** at the top, or start with `--no-lookup`. Do this before opening a capture of an attack if the attacker shouldn't notice.

## Warnings

A device with a warning gets a mark on the map, and the Warnings tab lists them all. Saved captures are checked too.

| Possible attack or risk | What sets it off |
|---|---|
| Port scan | 15 ports tried on one device in a minute without an answer |
| Looking for devices | 30 addresses tried in a minute |
| Password guessing | 12 new SSH, Telnet, FTP, Remote Desktop or VNC connections to one device in a minute |
| Connection flood | 500 connections opened in 5 seconds, with few completed |
| Address takeover | Two network cards claim the same address |
| Second DHCP server | Two servers give out addresses |
| Unencrypted password | A login over Telnet, FTP or plain HTTP (the password isn't put in the warning) |
| Odd name lookups | 30 long, different names under one domain in a minute |

| Bottleneck | What sets it off |
|---|---|
| Lost packets | 3% of the data sent again, and at least 15 packets, within 30 seconds |
| Device can't keep up | It says 5 times in 30 seconds that its buffer is full |
| Slow to answer | Connections or name lookups typically take over 0.3 seconds |
| Not answering | 6 repeated tries in a minute without an answer |
| Network card full | 80% of its speed for 5 seconds (live only, if the card reports its speed) |
| Broadcast storm | 500 broadcast packets a second for 3 seconds |

A warning is a hint, not proof: backups, monitoring and inventory tools can look like attacks. No warnings doesn't mean that the network is safe either, because slow or encrypted attacks don't show. It only watches and never blocks anything, so it doesn't replace a firewall or an intrusion detection system such as Suricata. The limits are at the top of `findings.py`.

## Other ways to start it on Linux

```
./start.sh --sample              # the invented network, no password needed
./start.sh capture.pcap          # open a saved capture, no password needed
./start.sh --no-capture          # skip the password; only files and the sample
./start.sh --no-lookup           # don't ask the DNS server for names
./start.sh --no-browser          # only print the link
```

On a server without a desktop, connect with `ssh -L 8765:localhost:8765 yourserver`, run `./start.sh` there, and open the link it prints on your own computer.

## Good to know

- **Only capture on networks you own or have permission to monitor.** Saved captures can hold private data.
- Outside addresses appear when something uses the internet. If that side stays empty, open a website, and check that you picked the network card that says so on the map.
- A switch only sends you your own traffic and broadcasts. To see other devices talk to each other, capture on the router, or on a switch port that mirrors the others.
- Encrypted traffic stays encrypted. You see who talks to whom and how much, not what is said.
- It keeps the latest 200,000 packets, up to 128 MB. The map draws the 12 busiest on each side.
- It understands far fewer protocols than Wireshark. For a deep look, save the capture and open it there.
- A VLAN only shows if the packets have a tag. Most switch ports remove it, so capture on a trunk port to see all VLANs. On Windows, many network cards remove the tags too. That depends on the card's driver.
- Text in unencrypted packets is shown as it is, and can include passwords.
- A router lists the packets that are addressed to the router itself, not those it passes on for others.

## How it is built

The Linux version:

| File | Job |
|---|---|
| `capture.py` | Reads the network card. The only part that runs as root. |
| `packets.py` | Works out what each packet says. |
| `network.py` | Keeps the packets, and works out the devices and routers. |
| `findings.py` | Looks for attacks and bottlenecks. |
| `lookup.py` | Asks the DNS server for names. |
| `pcapfile.py` | Reads and writes capture files. |
| `network_map.py` | Serves the page to this computer only, behind a private link. |
| `demo.py` | Makes up the sample network. |
| `static/` | The page. |

Run the tests with `python3 -m unittest discover tests`. As root, they also try a real capture.

The Windows version is in `windows/`, written in C#. `NetworkMap.Core` follows the same rules as the Python files above, so a change to those needs the same change there. `compare_engines.py` runs the same traffic through both and lists every difference. `NetworkMap` is the window. Build it on Windows with the .NET 10 SDK or newer:

```
dotnet publish windows/NetworkMap -c Release -o out
```

GitHub tests and builds both packages after every push. To release a new version, raise the `Version` in `windows/NetworkMap/NetworkMap.csproj` on the main branch.
