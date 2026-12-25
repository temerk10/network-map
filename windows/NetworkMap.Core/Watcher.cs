namespace NetworkMap.Core;

/// <summary>A warning. Title and Seen hold {src} and {dst} where the names go.</summary>
public sealed class Finding
{
    public required string Rule;
    public required bool IsAttack;
    public bool IsSerious;
    public string Title = "", Seen = "";
    public string? Source, Target;
    public double First, Last;
}

/// <summary>
/// Watches the traffic for signs of an attack or of a bottleneck. The same checks and limits
/// as findings.py in the Linux version, where they are explained. None of them is proof.
/// </summary>
public sealed class Watcher(IEnumerable<string> own, double speed = 0)
{
    const double Minute = 60;

    // Possible attacks
    const int ScanPorts = 15, SweepDevices = 30, LoginTries = 12, FloodOpenings = 500;
    const double FloodSeconds = 5;
    const int OddNameLength = 50, OddNames = 30;

    // Bottlenecks
    const double ResentSeconds = 30, ResentShare = 0.03, SlowSeconds = 0.3, LinkShare = 0.8;
    const int ResentLeast = 15, FullBufferTimes = 5, SlowLeast = 5, NoAnswerTries = 6;
    const int LinkSeconds = 5, StormPackets = 500, StormSeconds = 3;

    const byte Fin = 1, Syn = 2, Rst = 4, Ack = 16;
    const int MaxTracked = 20000, MaxFindings = 200;  // So a flood can't use up the memory.

    static readonly Dictionary<int, string> LoginPorts = new()
        { [21] = "FTP", [22] = "SSH", [23] = "Telnet", [3389] = "Remote Desktop", [5900] = "VNC" };

    /// <summary>Remembers items for a while, such as the ports tried in the last minute.</summary>
    sealed class Recent<T>(double seconds = Minute)
    {
        readonly Queue<(double Time, T Item)> items = new();

        /// <summary>How many there are, perhaps with some that are too old.</summary>
        public int Held => items.Count;

        public void Add(double now, T item)
        {
            if (items.Count == 2000) items.Dequeue();
            items.Enqueue((now, item));
            Trim(now);
        }

        void Trim(double now)
        {
            while (items.Count > 0 && items.Peek().Time < now - seconds) items.Dequeue();
        }

        public int Count(double now)
        {
            Trim(now);
            return items.Count;
        }

        public HashSet<T> Distinct(double now)
        {
            Trim(now);
            return [.. items.Select(i => i.Item)];
        }
    }

    /// <summary>One direction of one TCP connection.</summary>
    sealed class Flow
    {
        public double? Opened;
        public int Tries;
        public bool Answered, Completed;
        public uint? Next;                                  // The sequence number expected next.
        public readonly Queue<(uint Reached, double Time)> Passed = new();

        public void Reset()
        {
            (Opened, Tries, Answered, Completed, Next) = (null, 0, false, false, null);
            Passed.Clear();
        }
    }

    sealed class Share
    {
        public double Start;
        public int Data, Resent;
    }

    readonly HashSet<string> own = [.. own];
    readonly Dictionary<(string, string?, string?, string?), Finding> findings = [];
    readonly Store<(string, int, string, int), Flow> flows = new(MaxTracked, () => new());
    readonly Store<(string, string), Recent<int>> tried = new(MaxTracked, () => new()), accepted = new(MaxTracked, () => new());
    readonly Store<(string, string), Recent<string>> reached = new(MaxTracked, () => new()), oddNames = new(MaxTracked, () => new());
    readonly Store<(string, string, int), Recent<bool>> logins = new(MaxTracked, () => new());
    readonly Store<(string, int), Recent<string>> openings = new(MaxTracked, () => new(FloodSeconds));
    readonly Store<(string, int), Recent<bool>> completions = new(MaxTracked, () => new(FloodSeconds)), unanswered = new(MaxTracked, () => new());
    readonly Store<(string, string), Queue<double>> answers = new(MaxTracked, () => new());
    readonly Store<(string, int, string, int), double[]> lookups = new(MaxTracked, () => new double[1]);
    readonly Store<(string, string), Share> shares = new(MaxTracked, () => new());
    readonly Store<(string, string), Recent<bool>> fullBuffers = new(MaxTracked, () => new(ResentSeconds));
    readonly Store<string, Dictionary<string, double>> claims = new(MaxTracked, () => []);
    readonly Store<string, int[]> changes = new(MaxTracked, () => new int[1]);
    readonly Dictionary<string, double> dhcpServers = [];

    // Counted for one second at a time
    long? second;
    long sent, received;
    int broadcasts, busySeconds, stormSeconds;
    readonly Dictionary<(string, string), long> senders = [];
    readonly Dictionary<string, long> shouters = [];

    public IReadOnlyCollection<Finding> Findings => findings.Values;

    /// <summary>Add a warning, or bring the same one up to date.</summary>
    void Report(string rule, bool attack, bool serious, double now, string title, string seen,
        string? source = null, string? target = null, string? extra = null)
    {
        var key = (rule, source, target, extra);
        if (!findings.TryGetValue(key, out var finding))
        {
            if (findings.Count >= MaxFindings) return;
            finding = findings[key] = new Finding
                { Rule = rule, IsAttack = attack, Source = source, Target = target, First = now };
        }
        finding.IsSerious |= serious;
        (finding.Title, finding.Seen, finding.Last) = (title, seen, now);
    }

    public void Add(Packet p)
    {
        if (p.Source == "" || p.Target == "") return;
        Pace(p);
        if (p.Flags != null) CheckTcp(p);
        else if (p.IsArp) CheckArp(p);
        else if (p.Dns != null) CheckDns(p);
        else if (p.DhcpServer) CheckDhcp(p);
        if (p.ClearLogin != null)
        {
            // With Telnet it is the server that shows a password is coming.
            var (who, where) = p.ClearLogin == "Telnet" ? (p.Target, p.Source) : (p.Source, p.Target);
            Report("clear", true, false, p.Time, "Password sent without encryption",
                $"{{src}} logged in to {{dst}} over {p.ClearLogin}, which doesn't hide the password.", who, where, p.ClearLogin);
        }
    }

    // TCP: scans, floods, password guessing, loss and slow answers

    void CheckTcp(Packet p)
    {
        var (now, flags) = (p.Time, p.Flags!.Value);
        int sourcePort = p.SourcePort!.Value, targetPort = p.TargetPort!.Value;
        var here = (p.Source, sourcePort, p.Target, targetPort);
        var back = (p.Target, targetPort, p.Source, sourcePort);
        if ((flags & Syn) != 0 && (flags & Ack) == 0)
        {
            CheckOpening(p, here, targetPort);
        }
        else if ((flags & Syn) != 0)
        {
            flows[here].Reset();  // The same ports may have been used before.
            if (flows.Find(back) is { Opened: { } opened, Answered: false } opening)
            {
                opening.Answered = true;
                accepted[(p.Target, p.Source)].Add(now, sourcePort);
                if (opening.Tries == 1)  // Otherwise it isn't clear which try was answered.
                    CheckAnswerTime(p, now - opened, "slow");
            }
        }
        else if ((flags & Rst) != 0)
        {
            if (flows.Find(back) is { } opening) opening.Answered = true;
        }
        else
        {
            if (flows.Find(here) is { Answered: true, Completed: false } opening)
            {
                opening.Completed = true;
                completions[(p.Target, targetPort)].Add(now, true);
            }
            if (p.Window == 0 && (flags & Fin) == 0)
            {
                var full = fullBuffers[(p.Source, p.Target)];
                full.Add(now, true);
                if (full.Count(now) >= FullBufferTimes)
                    Report("buffer", false, false, now, "{src} can't keep up",
                        $"It told {{dst}} to stop sending {full.Count(now)} times in 30 seconds, because its buffer was full.",
                        p.Source, p.Target);
            }
        }
        if (p.Size > 1) CheckLoss(p, here);  // A single byte is a keep-alive, which repeats on purpose.
    }

    void CheckOpening(Packet p, (string, int, string, int) here, int port)
    {
        var now = p.Time;
        var service = (p.Target, port);
        if (flows.Find(here) is { Opened: not null, Answered: false, Tries: > 0 } waiting)
        {
            waiting.Tries++;
            var silent = unanswered[service];
            silent.Add(now, true);
            if (silent.Count(now) >= NoAnswerTries && completions[service].Held == 0)
                Report("silent", false, false, now, $"{{dst}} isn't answering on port {port}",
                    $"Connections were tried again {silent.Count(now)} times in a minute without any answer.",
                    p.Source, p.Target, port.ToString());
            return;
        }
        var flow = flows[here];
        flow.Reset();
        (flow.Opened, flow.Tries) = (now, 1);

        var ports = tried[(p.Source, p.Target)];
        ports.Add(now, port);
        if (ports.Held >= ScanPorts)
        {
            var all = ports.Distinct(now);
            var closed = all.Except(accepted[(p.Source, p.Target)].Distinct(now)).Count();
            if (closed >= ScanPorts)
                Report("scan", true, true, now, "Port scan of {dst}",
                    $"{{src}} tried {all.Count} different ports on {{dst}} in a minute, as someone does when looking for a way in.",
                    p.Source, p.Target);
        }

        // Login and file sharing ports are rarely used toward many outside addresses.
        if (p.TargetIsLocal || LoginPorts.ContainsKey(port) || port == 445) CheckSweep(p, port.ToString(), p.Target);

        if (LoginPorts.TryGetValue(port, out var login))
        {
            var tries = logins[(p.Source, p.Target, port)];
            tries.Add(now, true);
            if (tries.Count(now) >= LoginTries)
                Report("login", true, true, now, "Possible password guessing on {dst}",
                    $"{{src}} opened {tries.Count(now)} {login} connections in a minute.", p.Source, p.Target, port.ToString());
        }

        var opened = openings[service];
        opened.Add(now, p.Source);
        if (opened.Held >= FloodOpenings && opened.Count(now) is >= FloodOpenings and var number
            && completions[service].Count(now) < number * 0.2)
        {
            var sources = opened.Distinct(now);
            Report("flood", true, true, now, "Connection flood against {dst}",
                $"At least {number} connections to port {port} were opened in 5 seconds from {sources.Count} "
                + $"address{(sources.Count == 1 ? "" : "es")}, and few were completed.",
                sources.Count == 1 ? sources.First() : null, p.Target, port.ToString());
        }
    }

    void CheckSweep(Packet p, string how, string target)
    {
        var devices = reached[(p.Source, how)];
        devices.Add(p.Time, target);
        if (devices.Held < SweepDevices) return;
        var number = devices.Distinct(p.Time).Count;
        if (number >= SweepDevices)
            Report("sweep", true, false, p.Time, "{src} is looking for devices",
                $"It tried to reach {number} addresses {(how == "ARP" ? "with ARP" : "on port " + how)} in a minute.",
                p.Source, null, how);
    }

    static (string, string) Pair(Packet p) =>
        string.CompareOrdinal(p.Source, p.Target) < 0 ? (p.Source, p.Target) : (p.Target, p.Source);

    void CheckLoss(Packet p, (string, int, string, int) here)
    {
        var now = p.Time;
        var flow = flows[here];
        var end = p.Sequence + (uint)p.Size;  // Starts over after 4 GB, as it does in TCP.
        var share = shares[Pair(p)];
        if (now - share.Start > ResentSeconds) (share.Start, share.Data, share.Resent) = (now, 0, 0);
        share.Data++;
        if (flow.Next is not { } next || (int)(end - next) > 0)
        {
            flow.Next = end;
            if (flow.Passed.Count == 32) flow.Passed.Dequeue();
            flow.Passed.Enqueue((end, now));
        }
        else if (SentAgain(flow, end, now))
        {
            share.Resent++;
            if (share.Resent < ResentLeast || share.Resent < share.Data * ResentShare) return;
            var part = 100.0 * share.Resent / share.Data;
            var (first, other) = Pair(p);
            Report("resent", false, part >= 10, now, "Packets lost between {src} and {dst}",
                $"{share.Resent} of {share.Data} data packets ({Math.Round(part)}%) had to be sent again.", first, other);
        }
    }

    /// <summary>
    /// Tells data that was sent again from data that only arrived out of order. Like TCP itself,
    /// take it as lost once three later packets went by. A copy that turns up almost at once is
    /// reordering, or the capture seeing a packet twice.
    /// </summary>
    static bool SentAgain(Flow flow, uint end, double now)
    {
        var (later, since) = (0, now);
        foreach (var (reached, time) in flow.Passed.Reverse())
        {
            if ((int)(reached - end) < 0) break;
            (later, since) = (later + 1, time);
        }
        return later > 3 || now - since > 0.003;
    }

    /// <summary>p is the answer, so its sender is the slow one.</summary>
    void CheckAnswerTime(Packet p, double seconds, string rule)
    {
        var times = answers[(rule, p.Source)];
        if (times.Count == 20) times.Dequeue();
        times.Enqueue(seconds);
        if (seconds <= SlowSeconds || times.Count < SlowLeast) return;
        var sorted = times.Order().ToList();
        var middle = (sorted[(sorted.Count - 1) / 2] + sorted[sorted.Count / 2]) / 2;
        if (middle > SlowSeconds)
            Report(rule, false, false, p.Time, "{dst} is slow to answer",
                $"It took {(int)(middle * 1000)} ms to answer a typical {(rule == "slow-dns" ? "name lookup" : "new connection")}.",
                null, p.Source);
    }

    // Other protocols

    void CheckArp(Packet p)
    {
        if (p.ArpRequest && p.ArpTarget != p.Source) CheckSweep(p, "ARP", p.ArpTarget!);
        // An address is only claimed by someone who has one. Shared failover cards are normal.
        if (p.Source.Contains(':') || p.SourceMac is not { } mac || mac.StartsWith("00:00:5e:00:0")) return;
        var known = claims[p.Source];
        var others = known.Where(c => c.Key != mac && p.Time - c.Value < 5 * Minute).Select(c => c.Key).ToList();
        var newest = known.Count > 0 ? known.MaxBy(c => c.Value).Key : mac;
        known[mac] = p.Time;
        if (known.Count > 10) known.Remove(known.MinBy(c => c.Value).Key);
        var changed = changes[p.Source];
        if (others.Count == 0) return;
        if (newest != mac) changed[0]++;
        if (changed[0] == 0) return;
        var fighting = changed[0] > 1;
        var cards = others.Take(2).Append(mac).Order(StringComparer.Ordinal);
        Report("arp", true, fighting, p.Time,
            fighting ? "Two cards claim the address of {src}" : "The address of {src} moved to another card",
            $"{p.Source} was used by {string.Join(" and ", cards)}. Someone who takes over an address can read or change its traffic.",
            p.Source);
    }

    void CheckDns(Packet p)
    {
        var (number, reply, name) = p.Dns!.Value;
        // Address lookups, also our own, are often slow without being a problem.
        if (name.EndsWith(".arpa", StringComparison.OrdinalIgnoreCase)) return;
        int source = p.SourcePort!.Value, target = p.TargetPort!.Value;
        if (reply)
        {
            var asked = (p.Target, target, p.Source, number);
            if (lookups.Find(asked) is not { } when) return;
            lookups.Remove(asked);
            CheckAnswerTime(p, p.Time - when[0], "slow-dns");
            return;
        }
        var key = (p.Source, source, p.Target, number);
        if (lookups.Find(key) == null) lookups[key][0] = p.Time;
        if (name.EnumerateRunes().Count() < OddNameLength) return;
        var domain = string.Join(".", name.ToLowerInvariant().Split('.').TakeLast(2));
        var odd = oddNames[(p.Source, domain)];
        odd.Add(p.Time, name);
        if (odd.Held >= OddNames && odd.Distinct(p.Time).Count is >= OddNames and var different)
            Report("names", true, false, p.Time, "Odd name lookups by {src}",
                $"It looked up {different} long, different names in a minute, all under the same domain.", p.Source, null, domain);
    }

    void CheckDhcp(Packet p)
    {
        dhcpServers[p.Source] = p.Time;
        var servers = dhcpServers.Where(s => p.Time - s.Value < 3600).Select(s => s.Key).Order(StringComparer.Ordinal).ToList();
        if (dhcpServers.Count > 50) dhcpServers.Remove(dhcpServers.MinBy(s => s.Value).Key);
        if (servers.Count > 1)
            Report("dhcp", true, false, p.Time, "More than one DHCP server",
                $"Devices are being given addresses by {string.Join(" and ", servers.Take(4))}.");
    }

    // Speed: a full card, or a broadcast storm

    void Pace(Packet p)
    {
        var now = (long)p.Time;
        if (second is not { } current || now > current)
        {
            if (second is { } last) EndSecond(last, now == last + 1);
            second = now;
            (sent, received, broadcasts) = (0, 0, 0);
            senders.Clear();
            shouters.Clear();
        }
        if (own.Contains(p.Source)) sent += p.Length;
        else received += p.Length;
        if (speed > 0) senders[(p.Source, p.Target)] = senders.GetValueOrDefault((p.Source, p.Target)) + p.Length;
        if (p.Target == Packet.Everyone)
        {
            broadcasts++;
            shouters[p.Source] = shouters.GetValueOrDefault(p.Source) + 1;
        }
    }

    void EndSecond(long now, bool unbroken)
    {
        var busiest = Math.Max(sent, received) * 8;
        busySeconds = speed > 0 && busiest >= speed * LinkShare ? busySeconds + 1 : 0;
        if (busySeconds >= LinkSeconds)
        {
            var ((source, target), amount) = senders.MaxBy(s => s.Value);
            Report("full", false, true, now, "The network card is full",
                $"It is using {Math.Min(100, (long)(100 * busiest / speed))}% of its speed. The biggest part, "
                + $"{100 * amount / (sent + received)}%, goes from {{src}} to {{dst}}.", source, target);
        }
        stormSeconds = broadcasts >= StormPackets ? stormSeconds + 1 : 0;
        if (stormSeconds >= StormSeconds)
            Report("storm", false, true, now, "Broadcast storm",
                $"{broadcasts} packets a second are being sent to everyone, most of them by {{src}}.",
                shouters.MaxBy(s => s.Value).Key);
        if (!unbroken) busySeconds = stormSeconds = 0;
    }
}

/// <summary>A dictionary that makes what is missing, and drops its oldest entries when it gets too big.</summary>
public sealed class Store<TKey, TValue>(int most, Func<TValue> make) where TKey : notnull where TValue : class
{
    readonly Dictionary<TKey, LinkedListNode<(TKey Key, TValue Value)>> nodes = [];
    readonly LinkedList<(TKey Key, TValue Value)> order = new();

    public TValue? Find(TKey key) => nodes.TryGetValue(key, out var node) ? node.Value.Value : null;

    public void Remove(TKey key)
    {
        if (nodes.Remove(key, out var node)) order.Remove(node);
    }

    public TValue this[TKey key]
    {
        get
        {
            if (nodes.TryGetValue(key, out var node)) return node.Value.Value;
            if (nodes.Count >= most) Remove(order.First!.Value.Key);
            var value = make();
            nodes[key] = order.AddLast((key, value));
            return value;
        }
    }
}
