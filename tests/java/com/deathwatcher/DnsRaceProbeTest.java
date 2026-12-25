package com.deathwatcher;

import java.io.ByteArrayOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketAddress;

public final class DnsRaceProbeTest {
    private DnsRaceProbeTest() {}

    private static byte[] buildReply(byte[] query, int txid, int rcode, int[] ipv4) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(96);
        out.write((txid >>> 8) & 0xff);
        out.write(txid & 0xff);
        out.write(0x81); // QR=1, RD=1
        out.write(0x80 | (rcode & 0x0f));
        out.write(0x00);
        out.write(0x01); // QDCOUNT=1
        int an = (ipv4 == null) ? 0 : 1;
        out.write(0x00);
        out.write(an);
        out.write(0x00);
        out.write(0x00);
        out.write(0x00);
        out.write(0x00);
        int qEnd = 12;
        while (qEnd < query.length && query[qEnd] != 0) qEnd += (query[qEnd] & 0xff) + 1;
        qEnd += 5;
        out.write(query, 12, qEnd - 12);
        if (ipv4 != null) {
            out.write(0xc0);
            out.write(0x0c); // pointer to question name
            out.write(0x00);
            out.write(0x01); // A
            out.write(0x00);
            out.write(0x01); // IN
            out.write(0x00);
            out.write(0x00);
            out.write(0x00);
            out.write(0x3c); // TTL 60
            out.write(0x00);
            out.write(0x04); // RDLEN 4
            for (int b : ipv4) out.write(b & 0xff);
        }
        return out.toByteArray();
    }

    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    private static String[] runScenario(final int mode) throws Exception {
        try (final DatagramSocket srv = new DatagramSocket(0, InetAddress.getLoopbackAddress())) {
            final int port = srv.getLocalPort();
            Thread t = new Thread(() -> {
                try {
                    byte[] buf = new byte[512];
                    DatagramPacket q = new DatagramPacket(buf, buf.length);
                    srv.receive(q);
                    int txid = ((buf[0] & 0xff) << 8) | (buf[1] & 0xff);
                    SocketAddress cli = q.getSocketAddress();
                    if (mode == 0) {
                        byte[] r1 = buildReply(buf, txid, 0, new int[]{93, 184, 216, 34});
                        srv.send(new DatagramPacket(r1, r1.length, cli));
                    } else if (mode == 1) {
                        byte[] r1 = buildReply(buf, txid, 0, new int[]{93, 184, 216, 34});
                        srv.send(new DatagramPacket(r1, r1.length, cli));
                        Thread.sleep(30);
                        srv.send(new DatagramPacket(r1, r1.length, cli));
                    } else if (mode == 2) {
                        byte[] r1 = buildReply(buf, txid, 0, new int[]{198, 18, 0, 1});
                        byte[] r2 = buildReply(buf, txid, 0, new int[]{93, 184, 216, 34});
                        srv.send(new DatagramPacket(r1, r1.length, cli));
                        Thread.sleep(30);
                        srv.send(new DatagramPacket(r2, r2.length, cli));
                    } else if (mode == 3) {
                        byte[] wrong = buildReply(buf, txid ^ 0x1234, 3, null);
                        byte[] r1 = buildReply(buf, txid, 0, new int[]{93, 184, 216, 34});
                        srv.send(new DatagramPacket(wrong, wrong.length, cli));
                        Thread.sleep(20);
                        srv.send(new DatagramPacket(r1, r1.length, cli));
                    } else if (mode == 4) {
                        byte[] r1 = buildReply(buf, txid, 3, null);
                        byte[] r2 = buildReply(buf, txid, 0, new int[]{93, 184, 216, 34});
                        srv.send(new DatagramPacket(r1, r1.length, cli));
                        Thread.sleep(20);
                        srv.send(new DatagramPacket(r2, r2.length, cli));
                    }
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            });
            t.start();
            String[] res = DnsRaceProbe.probe("127.0.0.1", port, "example.com", 1000, 250);
            t.join(2000);
            return res;
        }
    }

    public static void main(String[] args) throws Exception {
        String[] s0 = runScenario(0);
        check("ok".equals(s0[0]) && "93.184.216.34".equals(s0[1]), "single reply ok: " + s0[0] + " " + s0[1]);

        String[] s1 = runScenario(1);
        check("ok".equals(s1[0]), "identical duplicate reply ignored: " + s1[0]);

        String[] s2 = runScenario(2);
        check("race".equals(s2[0]) && "198.18.0.1".equals(s2[1]) && "93.184.216.34".equals(s2[2]),
                "mismatched A reply reports race: " + s2[0] + " " + s2[1] + " " + s2[2]);

        String[] s3 = runScenario(3);
        check("ok".equals(s3[0]) && "93.184.216.34".equals(s3[1]), "mismatched TXID ignored: " + s3[0]);

        String[] s4 = runScenario(4);
        check("race".equals(s4[0]) && "RCODE=3".equals(s4[1]) && "93.184.216.34".equals(s4[2]),
                "RCODE mismatch reports race: " + s4[0] + " " + s4[1] + " " + s4[2]);

        System.out.println("DnsRaceProbeTest PASS (5 scenarios)");
    }
}
