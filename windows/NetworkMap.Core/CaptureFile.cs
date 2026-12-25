using System.Buffers.Binary;

namespace NetworkMap.Core;

/// <summary>The file isn't a capture file that can be read.</summary>
public sealed class CaptureFileException(string message) : Exception(message);

public readonly record struct RawPacket(double Time, int Link, int Length, byte[] Data);

/// <summary>Reads .pcap and .pcapng capture files, and writes .pcapng, as Wireshark does.</summary>
public static class CaptureFile
{
    const uint Section = 0x0A0D0D0A, Interface = 1, Simple = 3, Enhanced = 6;
    const uint MaxBlock = 16 * 1024 * 1024;
    const string Damaged = "The capture file is damaged.";

    /// <summary>Checks the start of the file at once, then reads the packets one by one.</summary>
    public static IEnumerable<RawPacket> Read(Stream stream)
    {
        var magic = Take(stream, 4);
        if (magic.Length == 4)
        {
            switch (BinaryPrimitives.ReadUInt32LittleEndian(magic))
            {
                case 0xA1B2C3D4: return ReadPcap(stream, false, 1e6);
                case 0xD4C3B2A1: return ReadPcap(stream, true, 1e6);
                case 0xA1B23C4D: return ReadPcap(stream, false, 1e9);
                case 0x4D3CB2A1: return ReadPcap(stream, true, 1e9);
                case Section: return ReadPcapNg(stream);
            }
        }
        throw new CaptureFileException("This isn't a .pcap or .pcapng capture file.");
    }

    static byte[] Take(Stream stream, int size)
    {
        var data = new byte[size];
        var got = stream.ReadAtLeast(data, size, throwOnEndOfStream: false);
        return got == size ? data : data[..got];
    }

    static uint U32(byte[] data, int at, bool big) => big
        ? BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(at)) : BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(at));

    static ushort U16(byte[] data, int at, bool big) => big
        ? BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(at)) : BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(at));

    static IEnumerable<RawPacket> ReadPcap(Stream stream, bool big, double ticks)
    {
        var header = Take(stream, 20);
        if (header.Length < 20) throw new CaptureFileException("The capture file is cut short.");
        var link = (int)(U32(header, 16, big) & 0xFFFF);
        while (true)
        {
            header = Take(stream, 16);
            if (header.Length < 16) yield break;
            uint stored = U32(header, 8, big), length = U32(header, 12, big);
            if (stored > MaxBlock) throw new CaptureFileException(Damaged);
            var data = Take(stream, (int)stored);
            if (data.Length < stored) yield break;  // Cut off in the middle of the last packet.
            yield return new RawPacket(U32(header, 0, big) + U32(header, 4, big) / ticks, link, Cap(length), data);
        }
    }

    static int Cap(uint length) => (int)Math.Min(length, int.MaxValue);

    static IEnumerable<RawPacket> ReadPcapNg(Stream stream)
    {
        var big = false;
        var interfaces = new List<(int Link, uint Snap, double Ticks, long Offset)>();
        var kindBytes = new byte[] { 0x0A, 0x0D, 0x0D, 0x0A };  // Already read by Read().
        while (kindBytes.Length == 4)
        {
            var sizeBytes = Take(stream, 4);
            if (sizeBytes.Length < 4) yield break;
            var kind = U32(kindBytes, 0, big);
            var start = 0;
            if (kind == Section)  // Reads the same in both byte orders.
            {
                var order = Take(stream, 4);
                start = order.Length;
                big = !order.AsSpan().SequenceEqual(new byte[] { 0x4D, 0x3C, 0x2B, 0x1A });
                interfaces.Clear();
            }
            var size = U32(sizeBytes, 0, big);
            if (size < 12 + start || size > MaxBlock || size % 4 != 0) throw new CaptureFileException(Damaged);
            var rest = Take(stream, (int)size - 8 - start);
            if (rest.Length < size - 8 - start) yield break;
            var body = rest[..^4];

            if (kind == Interface && body.Length >= 8)
            {
                var (ticks, offset) = TimeOptions(body, 8, big);
                interfaces.Add((U16(body, 0, big), U32(body, 4, big), ticks, offset));
            }
            else if (kind == Enhanced && body.Length >= 20)
            {
                var number = U32(body, 0, big);
                if (number < interfaces.Count)
                {
                    var (link, _, ticks, offset) = interfaces[(int)number];
                    var time = ((ulong)U32(body, 4, big) << 32) + U32(body, 8, big);
                    var end = (int)Math.Min((uint)body.Length, 20L + U32(body, 12, big));
                    yield return new RawPacket(time / ticks + offset, link, Cap(U32(body, 16, big)), body[20..end]);
                }
            }
            else if (kind == Simple && body.Length >= 4 && interfaces.Count > 0)
            {
                var length = U32(body, 0, big);
                var stored = Math.Min(length, interfaces[0].Snap == 0 ? length : interfaces[0].Snap);
                yield return new RawPacket(0, interfaces[0].Link, Cap(length), body[4..(int)Math.Min((uint)body.Length, 4L + stored)]);
            }
            kindBytes = Take(stream, 4);
        }
    }

    static (double Ticks, long Offset) TimeOptions(byte[] body, int at, bool big)
    {
        var (ticks, offset) = (1e6, 0L);
        while (body.Length - at >= 4)
        {
            int code = U16(body, at, big), size = U16(body, at + 2, big);
            if (code == 0) break;
            if (code == 9 && size == 1 && at + 4 < body.Length)
            {
                var value = body[at + 4];
                ticks = Math.Pow((value & 0x80) != 0 ? 2 : 10, value & 0x7F);
            }
            else if (code == 14 && size == 8 && at + 12 <= body.Length)
            {
                var value = body.AsSpan(at + 4);
                offset = big ? BinaryPrimitives.ReadInt64BigEndian(value) : BinaryPrimitives.ReadInt64LittleEndian(value);
            }
            at += 4 + (size + 3) / 4 * 4;
        }
        return (ticks, offset);
    }

    public static void Write(Stream stream, IEnumerable<RawPacket> packets)
    {
        using var writer = new BinaryWriter(stream, System.Text.Encoding.ASCII, leaveOpen: true);
        void Block(uint kind, byte[] head, byte[] data)
        {
            var padding = -(head.Length + data.Length) & 3;
            var size = head.Length + data.Length + padding + 12;
            writer.Write(kind);
            writer.Write(size);
            writer.Write(head);
            writer.Write(data);
            writer.Write(new byte[padding]);
            writer.Write(size);
        }

        static byte[] Numbers(params uint[] values) => [.. values.SelectMany(BitConverter.GetBytes)];

        Block(Section, Numbers(0x1A2B3C4D, 1, uint.MaxValue, uint.MaxValue), []);
        var interfaces = new Dictionary<int, uint>();
        foreach (var packet in packets)
        {
            if (!interfaces.TryGetValue(packet.Link, out var number))
            {
                interfaces[packet.Link] = number = (uint)interfaces.Count;
                Block(Interface, Numbers((uint)packet.Link, 0), []);
            }
            var ticks = (ulong)Math.Max(0, Math.Round(packet.Time * 1e6));
            Block(Enhanced, Numbers(number, (uint)(ticks >> 32), (uint)ticks, (uint)packet.Data.Length, (uint)packet.Length), packet.Data);
        }
    }
}
