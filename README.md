# Network map

A small network analyzer in the spirit of Wireshark that draws the traffic as a live map. Each device on your network is on the left, the outside addresses it talks to are on the right, and packets move along the lines between them. It is a separate program, not a version of Wireshark, and it opens and saves the same capture files.

![A map of seven devices connected through a router to websites, with a packet list below](docs/network_map.png)

*The picture shows the invented sample network that comes with it.*

```
./start.sh
```

It asks for your password, because reading from a network card needs admin rights, and then opens in your browser. If it says "Permission denied", run `bash start.sh`. It only needs Python 3.6 or newer, with nothing else to install.

## What it does

- **Map:** shows who talks to whom, by way of which router. Thicker lines carry more traffic, and colors show the kind.
- **Names:** devices and sites are named from the traffic itself (DHCP, DNS and secure connection requests). It never sends anything to look them up.
- **Details:** click a device, a line or a packet. A packet shows each layer and its raw bytes.
- **Filter:** type words such as `dns` or `192.168.1.5`, `port:443` for a port, or `-arp` to leave something out. Every word has to match.
- **Capture files:** opens `.pcap` and `.pcapng` files from Wireshark or tcpdump, and saves `.pcapng` files that Wireshark can open.

## Other ways to start it

```
./start.sh --sample              # the invented network, no password needed
./start.sh capture.pcap          # open a saved capture, no password needed
./start.sh --no-capture          # skip the password; only files and the sample
./start.sh --no-browser          # only print the link
```

On a server without a desktop, connect with `ssh -L 8765:localhost:8765 yourserver`, run `./start.sh` there, and open the link it prints on your own computer.

## Good to know

- **Only capture on networks you own or have permission to monitor.** Saved captures can hold private data.
- A switch only sends you your own traffic and broadcasts. To see other devices talk to each other, capture on the router, or on a switch port that mirrors the others.
- Encrypted traffic stays encrypted. You see who talks to whom and how much, not what is said.
- It keeps the latest 200,000 packets, up to 128 MB. The map draws the 12 busiest on each side.
- It understands far fewer protocols than Wireshark. For a deep look, save the capture and open it there.
- VLAN tags may be missing from live captures, because the network card often removes them first.

## How it is built

| File | Job |
|---|---|
| `capture.py` | Reads the network card. The only part that runs as root. |
| `packets.py` | Works out what each packet says. |
| `network.py` | Keeps the packets, and works out the devices and routers. |
| `pcapfile.py` | Reads and writes capture files. |
| `network_map.py` | Serves the page to this computer only, behind a private link. |
| `demo.py` | Makes up the sample network. |
| `static/` | The page. |

Run the tests with `python3 -m unittest discover tests`. As root, they also try a real capture.
