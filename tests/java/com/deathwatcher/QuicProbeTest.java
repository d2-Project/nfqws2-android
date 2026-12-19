package com.deathwatcher;

import java.io.ByteArrayOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.util.Arrays;

public final class QuicProbeTest {
    private static final String DCID = "8394c8f03e515708";
    private static int checks;

    // RFC 9001 Appendix A.3: a protected server Initial and its plaintext.
    private static final String A3_PACKET =
            "cf000000010008f067a5502a4262b500" +
            "4075c0d95a482cd0991cd25b0aac406a" +
            "5816b6394100f37a1c69797554780bb3" +
            "8cc5a99f5ede4cf73c3ec2493a1839b3" +
            "dbcba3f6ea46c5b7684df3548e7ddeb9" +
            "c3bf9c73cc3f3bded74b562bfb19fb84" +
            "022f8ef4cdd93795d77d06edbb7aaf2f" +
            "58891850abbdca3d20398c276456cbc4" +
            "2158407dd074ee";
    private static final String A3_PAYLOAD =
            "02000000000600405a020000560303ee" +
            "fce7f7b37ba1d1632e96677825ddf739" +
            "88cfc79825df566dc5430b9a045a1200" +
            "130100002e00330024001d00209d3c94" +
            "0d89690b84d08a60993c144eca684d10" +
            "81287c834d5311bcf32bb9da1a002b00" +
            "020304";

    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
        checks++;
    }

    private static String hex(byte[] data) {
        StringBuilder out = new StringBuilder(data.length * 2);
        for (byte b : data) {
            out.append(Character.forDigit((b >>> 4) & 0xf, 16));
            out.append(Character.forDigit(b & 0xf, 16));
        }
        return out.toString();
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    public static void main(String[] args) throws Exception {
        a1Keys();
        a2HeaderProtection();
        a3ServerInitial();
        a3Seal();
        a4RetryTag();
        helloVerdict();
        retryVerdict();
        forgedRetryVerdict();
        versionNegotiationVerdict();
        closeVerdict();
        resetVerdict();
        ackOnlyVerdict();
        garbageVerdict();
        timeoutVerdict();
        retransmitLadder();
        ackThenHello();
        refusedPort();
        System.out.println("QuicProbeTest: " + checks + " checks passed");
    }

    private static void a1Keys() throws Exception {
        QuicProbe.Keys keys = QuicProbe.Keys.derive(QuicProbe.hex(DCID));
        check(hex(keys.clientKey.getEncoded()).equals("1f369613dd76d5467730efcbe3b1a22d"),
                "A.1 client key");
        check(hex(keys.clientIv).equals("fa044b2f42a3fd3b46fb255c"), "A.1 client iv");
        check(hex(keys.clientHp.getEncoded()).equals("9f50449e04a0e810283a1e9933adedd2"),
                "A.1 client hp");
        check(hex(keys.serverKey.getEncoded()).equals("cf3a5331653c364c88f0f379b6067e37"),
                "A.1 server key");
        check(hex(keys.serverIv).equals("0ac1493ca1905853b0bba03e"), "A.1 server iv");
        check(hex(keys.serverHp.getEncoded()).equals("c206b8d9b9f0f37644430b490eeaa314"),
                "A.1 server hp");
    }

    private static void a2HeaderProtection() throws Exception {
        QuicProbe.Keys keys = QuicProbe.Keys.derive(QuicProbe.hex(DCID));
        byte[] sample = QuicProbe.hex("d1b1c98dd7689fb8ec11d242b123dc9b");
        byte[] mask = QuicProbe.aesEcb(keys.clientHp, sample);
        check(hex(mask).startsWith("437b9aec36"), "A.2 header protection mask");
        byte[] header = QuicProbe.hex("c300000001088394c8f03e5157080000449e00000002");
        header[0] ^= (byte) (mask[0] & 0x0f);
        for (int i = 0; i < 4; i++) header[18 + i] ^= mask[1 + i];
        check(hex(header).equals("c000000001088394c8f03e5157080000449e7b9aec34"),
                "A.2 masked header");
    }

    private static void a3ServerInitial() throws Exception {
        QuicProbe.Keys keys = QuicProbe.Keys.derive(QuicProbe.hex(DCID));
        byte[] packet = QuicProbe.hex(A3_PACKET);
        byte[] plain = QuicProbe.openInitial(packet, keys.serverKey, keys.serverIv, keys.serverHp);
        check(plain != null && hex(plain).equals(hex(QuicProbe.hex(A3_PAYLOAD))),
                "A.3 server Initial opens to the published payload");
        QuicProbe.Reply reply = QuicProbe.parseReply(packet, keys, QuicProbe.hex(DCID));
        check(reply != null && reply.kind == QuicProbe.Reply.KIND_INITIAL, "A.3 reply is an Initial");
        check(reply.cryptoOffset == 0 && reply.crypto != null && reply.crypto[0] == 0x02,
                "A.3 reply carries the ServerHello");
    }

    private static void a3Seal() throws Exception {
        QuicProbe.Keys keys = QuicProbe.Keys.derive(QuicProbe.hex(DCID));
        byte[] sealed = QuicProbe.initialPacket(keys.serverKey, keys.serverIv, keys.serverHp,
                new byte[0], QuicProbe.hex("f067a5502a4262b5"), QuicProbe.hex(A3_PAYLOAD), 1, 0);
        check(hex(sealed).equals(hex(QuicProbe.hex(A3_PACKET))),
                "A.3 sealing reproduces the published packet");
    }

    private static void a4RetryTag() throws Exception {
        byte[] retry = QuicProbe.hex("ff000000010008f067a5502a4262b5746f6b656e");
        byte[] tag = QuicProbe.retryTag(QuicProbe.hex(DCID), retry, retry.length);
        check(hex(tag).equals("04a265ba2eff4d829058fb3f0f2496ba"), "A.4 Retry integrity tag");
        QuicProbe.Keys keys = QuicProbe.Keys.derive(QuicProbe.hex(DCID));
        byte[] packet = concat(retry, tag);
        QuicProbe.Reply reply = QuicProbe.parseReply(packet, keys, QuicProbe.hex(DCID));
        check(reply != null && reply.kind == QuicProbe.Reply.KIND_RETRY && reply.retryAuthenticated,
                "A.4 authenticated Retry");
        packet[packet.length - 1] ^= 0x01;
        reply = QuicProbe.parseReply(packet, keys, QuicProbe.hex(DCID));
        check(reply != null && reply.kind == QuicProbe.Reply.KIND_RETRY && !reply.retryAuthenticated,
                "A.4 forged Retry does not authenticate");
    }

    private static void helloVerdict() throws Exception {
        Result r = run("hello", 2000, 1);
        check(r.verdict[0].equals("ok") && r.verdict[1].equals("server_hello"),
                "a ServerHello is ok");
        check(r.firstPacket != null && r.firstPacket.length == 1250,
                "client Initial is padded to 1250 bytes");
        byte[] dcid = dcidOf(r.firstPacket);
        check(dcid.length == 8, "8-byte destination connection ID");
        check(scidOf(r.firstPacket).length == 0, "Chromium shape sends no source connection ID");
        QuicProbe.Keys keys = QuicProbe.Keys.derive(dcid);
        byte[] plain = QuicProbe.openInitial(r.firstPacket, keys.clientKey, keys.clientIv, keys.clientHp);
        check(plain != null && plain[0] == 0x06, "Initial carries a CRYPTO frame");
        int[] next = new int[1];
        long offset = QuicProbe.readVarint(plain, 1, next);
        long len = QuicProbe.readVarint(plain, next[0], next);
        check(offset == 0 && len > 0 && next[0] + len <= plain.length, "CRYPTO frame at offset 0");
        byte[] hello = Arrays.copyOfRange(plain, next[0], next[0] + (int) len);
        check(hello[0] == 0x01, "CRYPTO carries a ClientHello");
        check(hello[38] == 0, "QUIC ClientHello has an empty legacy session id");
        String text = new String(hello, "ISO-8859-1");
        check(text.contains("example.com"), "ClientHello carries the SNI");
        check(hasExtension(hello, 0x0000), "server_name extension");
        check(hasExtension(hello, 0x000a), "supported_groups extension");
        check(hasExtension(hello, 0x000d), "signature_algorithms extension");
        check(hasExtension(hello, 0x002b), "supported_versions extension");
        check(hasExtension(hello, 0x0033), "key_share extension");
        check(hasExtension(hello, 0x0010), "ALPN extension");
        check(hasExtension(hello, 0x0039), "quic_transport_parameters extension");
    }

    private static void retryVerdict() throws Exception {
        String[] v = run("retry", 2000, 0).verdict;
        check(v[0].equals("ok") && v[1].equals("retry"), "an authenticated Retry is ok");
    }

    private static void forgedRetryVerdict() throws Exception {
        String[] v = run("forged", 2000, 0).verdict;
        check(v[0].equals("spoof") && v[1].equals("retry_forged"),
                "a Retry with a bad integrity tag is a spoof");
    }

    private static void versionNegotiationVerdict() throws Exception {
        String[] v = run("vn", 2000, 0).verdict;
        check(v[0].equals("vn") && v[1].equals("version_negotiation"),
                "version 0 is a version negotiation");
    }

    private static void closeVerdict() throws Exception {
        String[] v = run("close", 2000, 0).verdict;
        check(v[0].equals("closed") && v[1].equals("close:10"),
                "CONNECTION_CLOSE keeps its error code");
    }

    private static void resetVerdict() throws Exception {
        String[] v = run("reset", 150, 0).verdict;
        check(v[0].equals("closed") && v[1].equals("reset"),
                "a short header alone is a stateless reset");
    }

    private static void ackOnlyVerdict() throws Exception {
        String[] v = run("ack", 150, 0).verdict;
        check(v[0].equals("closed") && v[1].equals("answered"),
                "an ACK-only Initial is answered without a handshake");
    }

    private static void garbageVerdict() throws Exception {
        String[] v = run("garbage", 150, 0).verdict;
        check(v[0].equals("closed") && v[1].equals("unreadable"),
                "an Initial no key opens is not silence");
    }

    private static void timeoutVerdict() throws Exception {
        String[] v = run("none", 150, 0).verdict;
        check(v[0].equals("drop") && v[1].equals("timeout"), "silence is a drop");
    }

    private static void retransmitLadder() throws Exception {
        Result r = run("none", 1000, 1);
        check(r.verdict[0].equals("drop"), "silence after one repeat is still a drop");
        check(r.received == 2, "one PTO repeat is sent inside the window, got " + r.received);
    }

    private static void ackThenHello() throws Exception {
        Result r = run("ack_then_hello", 2500, 1);
        check(r.verdict[0].equals("ok") && r.verdict[1].equals("server_hello"),
                "a ServerHello to the repeated Initial is ok");
        check(r.received >= 2, "the probe repeats an ACK-only flight");
    }

    private static void refusedPort() throws Exception {
        DatagramSocket socket = new DatagramSocket(0, InetAddress.getLoopbackAddress());
        int port = socket.getLocalPort();
        socket.close();
        String[] v = QuicProbe.probeAddr(InetAddress.getLoopbackAddress(), "example.com", port, 500, 0);
        check(v[0].equals("refused") && v[1].equals("port_unreachable"),
                "ICMP port unreachable is refused, got " + v[0] + "/" + v[1]);
    }

    private static final class Result {
        String[] verdict;
        byte[] firstPacket;
        int received;
    }

    private static Result run(String mode, long windowMs, int retransmits) throws Exception {
        final DatagramSocket server = new DatagramSocket(0, InetAddress.getLoopbackAddress());
        server.setSoTimeout(4000);
        final int port = server.getLocalPort();
        final Result result = new Result();
        Thread thread = new Thread(() -> {
            byte[] buf = new byte[4096];
            try {
                while (true) {
                    DatagramPacket packet = new DatagramPacket(buf, buf.length);
                    server.receive(packet);
                    byte[] data = Arrays.copyOf(packet.getData(), packet.getLength());
                    int index = result.received++;
                    if (index == 0) result.firstPacket = data;
                    try {
                        respond(server, packet, data, mode, index);
                    } catch (Exception ignored) {
                    }
                }
            } catch (SocketTimeoutException | SocketException e) {
                // The probe is done and the socket is closed.
            }
        }, "quic-test-server");
        thread.setDaemon(true);
        thread.start();
        result.verdict = QuicProbe.probeAddr(InetAddress.getLoopbackAddress(), "example.com",
                port, windowMs, retransmits);
        server.close();
        thread.join(1000);
        return result;
    }

    private static void respond(DatagramSocket server, DatagramPacket packet, byte[] data,
            String mode, int index) throws Exception {
        switch (mode) {
            case "hello":
                sendFrames(server, packet, data, cryptoFrames(serverHello()));
                break;
            case "ack_then_hello":
                sendFrames(server, packet, data, index == 0 ? ackFrames() : cryptoFrames(serverHello()));
                break;
            case "ack":
                sendFrames(server, packet, data, ackFrames());
                break;
            case "close":
                sendFrames(server, packet, data, closeFrames(10));
                break;
            case "retry":
                sendRetry(server, packet, data, false);
                break;
            case "forged":
                sendRetry(server, packet, data, true);
                break;
            case "vn":
                sendVn(server, packet, data);
                break;
            case "reset":
                sendShort(server, packet);
                break;
            case "garbage":
                sendGarbage(server, packet, data);
                break;
            default:
                break;
        }
    }

    private static byte[] dcidOf(byte[] data) {
        int len = data[5] & 0xff;
        return Arrays.copyOfRange(data, 6, 6 + len);
    }

    private static byte[] scidOf(byte[] data) {
        int dcidLen = data[5] & 0xff;
        int at = 6 + dcidLen;
        int len = data[at] & 0xff;
        return Arrays.copyOfRange(data, at + 1, at + 1 + len);
    }

    private static void sendFrames(DatagramSocket server, DatagramPacket packet, byte[] data,
            byte[] frames) throws Exception {
        byte[] dcid = dcidOf(data);
        byte[] scid = scidOf(data);
        QuicProbe.Keys keys = QuicProbe.Keys.derive(dcid);
        byte[] reply = QuicProbe.initialPacket(keys.serverKey, keys.serverIv, keys.serverHp,
                scid, dcid, frames, 0, 0);
        server.send(new DatagramPacket(reply, reply.length, packet.getSocketAddress()));
    }

    private static byte[] cryptoFrames(byte[] message) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0x06);
        QuicProbe.writeVarint(out, 0);
        QuicProbe.writeVarint(out, message.length);
        out.write(message, 0, message.length);
        return out.toByteArray();
    }

    private static byte[] serverHello() {
        byte[] hello = new byte[1 + 3 + 2 + 32];
        hello[0] = 0x02;
        hello[1] = 0x00;
        hello[2] = 0x00;
        hello[3] = 0x2c;
        hello[4] = 0x03;
        hello[5] = 0x03;
        for (int i = 6; i < hello.length; i++) hello[i] = (byte) (i * 7);
        return hello;
    }

    private static byte[] ackFrames() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0x02);
        QuicProbe.writeVarint(out, 0);
        QuicProbe.writeVarint(out, 0);
        QuicProbe.writeVarint(out, 0);
        QuicProbe.writeVarint(out, 0);
        return out.toByteArray();
    }

    private static byte[] closeFrames(int code) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0x1c);
        QuicProbe.writeVarint(out, code);
        QuicProbe.writeVarint(out, 0);
        QuicProbe.writeVarint(out, 0);
        return out.toByteArray();
    }

    private static void sendRetry(DatagramSocket server, DatagramPacket packet, byte[] data,
            boolean forge) throws Exception {
        byte[] odcid = dcidOf(data);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0xf0); // long header, Retry
        QuicProbe.writeU32(out, 1);
        out.write(0); // destination connection ID = the client's source ID (empty)
        byte[] newScid = new byte[8];
        for (int i = 0; i < 8; i++) newScid[i] = (byte) (0xa0 + i);
        out.write(newScid.length);
        out.write(newScid, 0, newScid.length);
        out.write("token".getBytes("US-ASCII"), 0, 5);
        byte[] withoutTag = out.toByteArray();
        byte[] tag = QuicProbe.retryTag(odcid, withoutTag, withoutTag.length);
        if (forge) tag[0] ^= 0x01;
        out.write(tag, 0, tag.length);
        byte[] reply = out.toByteArray();
        server.send(new DatagramPacket(reply, reply.length, packet.getSocketAddress()));
    }

    private static void sendVn(DatagramSocket server, DatagramPacket packet, byte[] data)
            throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0xc0);
        QuicProbe.writeU32(out, 0);
        byte[] scid = scidOf(data);
        out.write(scid.length);
        out.write(scid, 0, scid.length);
        out.write(4);
        out.write(new byte[]{1, 2, 3, 4}, 0, 4);
        out.write(new byte[]{0x00, 0x00, 0x00, 0x01, 0x6b, 0x33, 0x43, (byte) 0xcf}, 0, 8);
        byte[] reply = out.toByteArray();
        server.send(new DatagramPacket(reply, reply.length, packet.getSocketAddress()));
    }

    private static void sendShort(DatagramSocket server, DatagramPacket packet) throws Exception {
        byte[] reply = new byte[41];
        reply[0] = 0x40;
        for (int i = 1; i < reply.length; i++) reply[i] = (byte) i;
        server.send(new DatagramPacket(reply, reply.length, packet.getSocketAddress()));
    }

    private static void sendGarbage(DatagramSocket server, DatagramPacket packet, byte[] data)
            throws Exception {
        byte[] scid = scidOf(data);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0xc0);
        QuicProbe.writeU32(out, 1);
        out.write(scid.length);
        out.write(scid, 0, scid.length);
        out.write(8);
        out.write(new byte[]{9, 9, 9, 9, 9, 9, 9, 9}, 0, 8);
        out.write(0); // token length
        QuicProbe.writeVarint(out, 2 + 20 + 16);
        out.write(new byte[38]);
        byte[] reply = out.toByteArray();
        server.send(new DatagramPacket(reply, reply.length, packet.getSocketAddress()));
    }

    private static boolean hasExtension(byte[] hello, int type) {
        int pos = 39;
        int sidLen = hello[38] & 0xff;
        pos += sidLen;
        int csLen = ((hello[pos] & 0xff) << 8) | (hello[pos + 1] & 0xff);
        pos += 2 + csLen;
        int compLen = hello[pos] & 0xff;
        pos += 1 + compLen;
        int extLen = ((hello[pos] & 0xff) << 8) | (hello[pos + 1] & 0xff);
        pos += 2;
        int end = pos + extLen;
        while (pos + 4 <= end) {
            int extType = ((hello[pos] & 0xff) << 8) | (hello[pos + 1] & 0xff);
            int len = ((hello[pos + 2] & 0xff) << 8) | (hello[pos + 3] & 0xff);
            if (extType == type) return true;
            pos += 4 + len;
        }
        return false;
    }
}
