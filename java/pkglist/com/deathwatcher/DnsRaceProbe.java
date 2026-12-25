package com.deathwatcher;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * One app_process per DNS sweep: detects injected UDP DNS race replies.
 * After the first reply matching TXID + QR=1 arrives, the socket listens
 * briefly for a second matching reply. Identical retransmissions are ignored;
 * a mismatched RCODE or sorted IPv4 A-record set reports "race".
 */
public final class DnsRaceProbe {
    static final int DEFAULT_PORT = 53;
    static final int FIRST_TIMEOUT_MS = 2000;
    static final int RACE_WINDOW_MS = 400;
    private static final int WORKERS = 8;
    private static final SecureRandom RANDOM = new SecureRandom();

    private DnsRaceProbe() {}

    static final class Reply {
        final int txid;
        final int rcode;
        final List<String> ips;

        Reply(int txid, int rcode, List<String> ips) {
            this.txid = txid;
            this.rcode = rcode;
            this.ips = ips;
        }

        String summary() {
            if (rcode != 0) return "RCODE=" + rcode;
            if (ips.isEmpty()) return "EMPTY";
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < ips.size(); i++) {
                if (i > 0) sb.append(',');
                sb.append(ips.get(i));
            }
            return sb.toString();
        }

        boolean differsFrom(Reply other) {
            return rcode != other.rcode || !ips.equals(other.ips);
        }
    }

    // stdin: index, dns_ip, domain. stdout: index, status(ok|race|timeout|error), first, second.
    public static void main(String[] args) throws IOException, InterruptedException {
        ExecutorService workers = Executors.newFixedThreadPool(WORKERS, task -> {
            Thread t = new Thread(task, "DnsRace");
            t.setDaemon(true);
            return t;
        });
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        String line;
        while ((line = in.readLine()) != null) {
            final String[] row = line.split("\t", -1);
            if (row.length < 3 || !row[0].matches("[0-9]+") || row[1].isEmpty() || row[2].isEmpty()) continue;
            workers.execute(() -> {
                String[] res = probe(row[1], DEFAULT_PORT, row[2], FIRST_TIMEOUT_MS, RACE_WINDOW_MS);
                System.out.println(row[0] + "\t" + res[0] + "\t" + res[1] + "\t" + res[2]);
            });
        }
        workers.shutdown();
        if (!workers.awaitTermination(55, TimeUnit.SECONDS)) workers.shutdownNow();
        System.out.flush();
    }

    static byte[] buildQuery(int txid, String domain) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(64);
        out.write((txid >>> 8) & 0xff);
        out.write(txid & 0xff);
        out.write(0x01); // RD
        out.write(0x00);
        out.write(0x00);
        out.write(0x01); // QDCOUNT=1
        for (int i = 0; i < 6; i++) out.write(0x00);
        String[] labels = domain.split("\\.");
        for (String label : labels) {
            byte[] raw = label.getBytes(StandardCharsets.US_ASCII);
            if (raw.length == 0 || raw.length > 63) continue;
            out.write(raw.length);
            out.write(raw, 0, raw.length);
        }
        out.write(0x00);
        out.write(0x00);
        out.write(0x01); // QTYPE=A
        out.write(0x00);
        out.write(0x01); // QCLASS=IN
        return out.toByteArray();
    }

    static int skipName(byte[] buf, int len, int start) {
        int pos = start;
        int steps = 0;
        while (pos < len && steps < 128) {
            int b = buf[pos] & 0xff;
            if (b == 0) return pos + 1;
            if ((b & 0xc0) == 0xc0) {
                return (pos + 1 < len) ? (pos + 2) : -1;
            }
            if ((b & 0xc0) != 0) return -1;
            pos += b + 1;
            steps++;
        }
        return -1;
    }

    static Reply parseReply(byte[] buf, int len, int expectedTxid) {
        if (len < 12) return null;
        int txid = ((buf[0] & 0xff) << 8) | (buf[1] & 0xff);
        if (txid != expectedTxid) return null;
        int flags = ((buf[2] & 0xff) << 8) | (buf[3] & 0xff);
        if ((flags & 0x8000) == 0) return null; // must be response (QR=1)
        int rcode = flags & 0x0f;
        int qd = ((buf[4] & 0xff) << 8) | (buf[5] & 0xff);
        int an = ((buf[6] & 0xff) << 8) | (buf[7] & 0xff);

        int pos = 12;
        for (int i = 0; i < qd; i++) {
            pos = skipName(buf, len, pos);
            if (pos < 0 || pos + 4 > len) return null;
            pos += 4;
        }
        List<String> ips = new ArrayList<>();
        for (int i = 0; i < an; i++) {
            pos = skipName(buf, len, pos);
            if (pos < 0 || pos + 10 > len) break;
            int type = ((buf[pos] & 0xff) << 8) | (buf[pos + 1] & 0xff);
            int rdlen = ((buf[pos + 8] & 0xff) << 8) | (buf[pos + 9] & 0xff);
            pos += 10;
            if (pos + rdlen > len) break;
            if (type == 1 && rdlen == 4) {
                ips.add((buf[pos] & 0xff) + "." + (buf[pos + 1] & 0xff) + "."
                        + (buf[pos + 2] & 0xff) + "." + (buf[pos + 3] & 0xff));
            }
            pos += rdlen;
        }
        Collections.sort(ips);
        return new Reply(txid, rcode, ips);
    }

    static String[] probe(String dnsIp, int port, String domain, int firstTimeoutMs, int raceWindowMs) {
        int txid = RANDOM.nextInt(65536);
        try (DatagramSocket sock = new DatagramSocket()) {
            InetAddress dst = InetAddress.getByName(dnsIp);
            byte[] q = buildQuery(txid, domain);
            sock.send(new DatagramPacket(q, q.length, dst, port));

            byte[] buf = new byte[1500];
            long firstDeadline = System.nanoTime() + firstTimeoutMs * 1_000_000L;
            Reply first = null;
            while (first == null) {
                long remMs = (firstDeadline - System.nanoTime()) / 1_000_000L;
                if (remMs <= 0) return new String[]{"timeout", "-", "-"};
                sock.setSoTimeout((int) Math.max(1L, remMs));
                DatagramPacket pkt = new DatagramPacket(buf, buf.length);
                try {
                    sock.receive(pkt);
                } catch (SocketTimeoutException e) {
                    return new String[]{"timeout", "-", "-"};
                }
                first = parseReply(buf, pkt.getLength(), txid);
            }

            long raceDeadline = System.nanoTime() + raceWindowMs * 1_000_000L;
            while (true) {
                long remMs = (raceDeadline - System.nanoTime()) / 1_000_000L;
                if (remMs <= 0) return new String[]{"ok", first.summary(), "-"};
                sock.setSoTimeout((int) Math.max(1L, remMs));
                DatagramPacket pkt = new DatagramPacket(buf, buf.length);
                try {
                    sock.receive(pkt);
                } catch (SocketTimeoutException e) {
                    return new String[]{"ok", first.summary(), "-"};
                }
                Reply second = parseReply(buf, pkt.getLength(), txid);
                if (second != null && second.differsFrom(first)) {
                    return new String[]{"race", first.summary(), second.summary()};
                }
            }
        } catch (IOException | RuntimeException e) {
            return new String[]{"error", "-", "-"};
        }
    }
}
