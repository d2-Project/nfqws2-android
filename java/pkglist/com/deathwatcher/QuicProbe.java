package com.deathwatcher;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.PortUnreachableException;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * One app_process per web sweep: a real QUIC v1 Initial per host, and what
 * answers it. curl --http3-only needs an HTTP/3 build Android does not ship and
 * only tells ok from fail; the Initial keys are derived from the connection ID
 * this probe chose (RFC 9001 section 5.2), so the reply is readable without any
 * TLS state and the verdict names what came back: a ServerHello or an
 * authenticated Retry (ok), a Retry whose integrity tag does not match (spoof),
 * a protected CONNECTION_CLOSE or stateless reset (closed), version negotiation
 * (vn), or silence (drop).
 */
public final class QuicProbe {
    static final int PORT = 443;
    /** Client Initial datagram size; RFC 9000 section 14.1 floor is 1200. */
    static final int DATAGRAM = 1250;
    static final int DCID_LEN = 8;
    /** Chromium sends no source connection ID in its Initial. */
    static final int SCID_LEN = 0;
    static final int PN_LEN = 2;
    static final int TAG_LEN = 16;
    static final int MAX_RETRANSMITS = 3;
    static final long PTO_FIRST_MS = 666;
    static final long WINDOW_MS = 6000;
    private static final int READ_BUF = 4096;
    private static final int MAX_CID = 20;
    private static final int WORKERS = 16;
    private static final int VERSION_1 = 1;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final byte[] SALT_V1 = hex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a");
    private static final byte[] RETRY_KEY = hex("be0c690b9f66575a1d766b54e368c84e");
    private static final byte[] RETRY_NONCE = hex("461599d35d632bf2239825bb");
    private static final byte[] EMPTY = new byte[0];

    private QuicProbe() {}

    // stdin: index, host. stdout: index, verdict, detail, elapsed_ms.
    public static void main(String[] args) throws IOException, InterruptedException {
        ExecutorService workers = Executors.newFixedThreadPool(WORKERS, task -> {
            Thread t = new Thread(task, "QUIC");
            t.setDaemon(true);
            return t;
        });
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        String line;
        while ((line = in.readLine()) != null) {
            final String[] row = line.split("\t", -1);
            if (row.length < 2 || !row[0].matches("[0-9]+") || row[1].isEmpty()) continue;
            workers.execute(() -> {
                long started = System.nanoTime();
                String[] verdict = probeHost(row[1], PORT, WINDOW_MS, MAX_RETRANSMITS);
                long ms = (System.nanoTime() - started) / 1_000_000L;
                System.out.println(row[0] + "\t" + verdict[0] + "\t" + verdict[1] + "\t" + ms);
            });
        }
        workers.shutdown();
        if (!workers.awaitTermination(80, TimeUnit.SECONDS)) workers.shutdownNow();
        System.out.flush();
    }

    static String[] probeHost(String host, int port, long windowMs, int retransmits) {
        InetAddress target = null;
        try {
            InetAddress[] addresses = InetAddress.getAllByName(host);
            for (InetAddress address : addresses) {
                if (address instanceof Inet4Address) {
                    target = address;
                    break;
                }
            }
            if (target == null && addresses.length > 0) target = addresses[0];
        } catch (UnknownHostException e) {
            return new String[]{"dns_fail", "domain_not_found"};
        } catch (RuntimeException e) {
            return new String[]{"dns_fail", "domain_not_found"};
        }
        if (target == null) return new String[]{"dns_fail", "domain_not_found"};
        return probeAddr(target, host, port, windowMs, retransmits);
    }

    // returns {verdict, detail}
    static String[] probeAddr(InetAddress addr, String host, int port, long windowMs, int retransmitsAllowed) {
        byte[] dcid = new byte[DCID_LEN];
        RANDOM.nextBytes(dcid);
        byte[] scid = new byte[SCID_LEN];
        Keys keys;
        byte[] hello;
        byte[] flight;
        try {
            keys = Keys.derive(dcid);
            hello = clientHello(host, scid);
            flight = clientInitial(keys, dcid, scid, hello, 0);
        } catch (GeneralSecurityException e) {
            return new String[]{"error", "key_schedule"};
        }

        DatagramSocket socket = null;
        try {
            socket = new DatagramSocket();
            socket.connect(new InetSocketAddress(addr, port));
            socket.send(new DatagramPacket(flight, flight.length));

            long deadline = System.nanoTime() + windowMs * 1_000_000L;
            byte[] buf = new byte[READ_BUF];
            DatagramPacket packet = new DatagramPacket(buf, buf.length);
            long nextPn = 1;
            long nextRetransmit = System.nanoTime() + PTO_FIRST_MS * 1_000_000L;
            int retransmits = 0;
            int unreadable = 0;
            boolean answered = false;
            Boolean retry = null;
            boolean negotiated = false;
            boolean reset = false;
            Long closeCode = null;
            boolean handshake = false;
            boolean settled = false;

            while (!settled) {
                long now = System.nanoTime();
                if (now >= deadline) break;
                if (retransmits < retransmitsAllowed && now >= nextRetransmit) {
                    try {
                        byte[] again = clientInitial(keys, dcid, scid, hello, nextPn++);
                        socket.send(new DatagramPacket(again, again.length));
                    } catch (GeneralSecurityException | IOException ignored) {
                        // The window is still open; the reply may already be on its way.
                    }
                    retransmits++;
                    nextRetransmit = now + (PTO_FIRST_MS * (1L << retransmits)) * 1_000_000L;
                }
                long waitNs;
                if (retransmits >= retransmitsAllowed) waitNs = deadline - System.nanoTime();
                else waitNs = Math.min(nextRetransmit, deadline) - System.nanoTime();
                if (waitNs <= 0) continue;
                int waitMs = (int) Math.max(1, (waitNs + 999_999) / 1_000_000);
                socket.setSoTimeout(waitMs);
                packet.setLength(buf.length);
                try {
                    socket.receive(packet);
                } catch (SocketTimeoutException e) {
                    continue;
                } catch (PortUnreachableException e) {
                    return new String[]{"refused", "port_unreachable"};
                }
                byte[] data = Arrays.copyOf(packet.getData(), packet.getLength());
                Reply reply = parseReply(data, keys, dcid);
                if (reply == null) {
                    unreadable++;
                    continue;
                }
                switch (reply.kind) {
                    case Reply.KIND_INITIAL:
                        answered = true;
                        if (reply.closeCode != null) {
                            closeCode = reply.closeCode;
                            settled = true;
                        } else if (reply.cryptoOffset == 0 && reply.crypto != null
                                && reply.crypto.length > 0 && reply.crypto[0] == 0x02) {
                            // ServerHello (or HelloRetryRequest): the handshake answered.
                            handshake = true;
                            settled = true;
                        }
                        // An acknowledgement alone does not settle the question:
                        // Cloudflare answers the first flight with an ACK and
                        // sends the ServerHello only to a repeat.
                        break;
                    case Reply.KIND_RETRY:
                        retry = reply.retryAuthenticated;
                        settled = true;
                        break;
                    case Reply.KIND_VN:
                        negotiated = true;
                        settled = true;
                        break;
                    case Reply.KIND_SHORT:
                        // Remembered, not final: Meta's edge sends a short-header
                        // packet before its readable Initial.
                        reset = true;
                        break;
                    default:
                        unreadable++;
                }
            }
            // Precedence follows the upstream verdict table: a Retry is the one
            // reply that is a finding (only a party that saw the Initial can
            // compute the tag), then a close, a ServerHello, negotiation, reset.
            if (retry != null) {
                return retry ? new String[]{"ok", "retry"} : new String[]{"spoof", "retry_forged"};
            }
            if (closeCode != null) return new String[]{"closed", "close:" + closeCode};
            if (handshake) return new String[]{"ok", "server_hello"};
            if (negotiated) return new String[]{"vn", "version_negotiation"};
            if (reset) return new String[]{"closed", "reset"};
            if (answered) return new String[]{"closed", "answered"};
            if (unreadable > 0) return new String[]{"closed", "unreadable"};
            return new String[]{"drop", "timeout"};
        } catch (PortUnreachableException e) {
            return new String[]{"refused", "port_unreachable"};
        } catch (SocketException e) {
            return new String[]{"error", "socket"};
        } catch (IOException e) {
            return new String[]{"error", "io"};
        } finally {
            if (socket != null) socket.close();
        }
    }

    static final class Reply {
        static final int KIND_INITIAL = 1;
        static final int KIND_RETRY = 2;
        static final int KIND_VN = 3;
        static final int KIND_SHORT = 4;

        int kind;
        boolean retryAuthenticated;
        Long closeCode;
        int cryptoOffset;
        byte[] crypto;

        void pushCrypto(int offset, byte[] chunk) {
            if (offset < 0 || chunk.length == 0 || offset > 65536 || chunk.length > 65536) return;
            if (crypto == null) {
                cryptoOffset = offset;
                crypto = new byte[chunk.length];
                System.arraycopy(chunk, 0, crypto, 0, chunk.length);
                return;
            }
            int base = Math.min(cryptoOffset, offset);
            int end = Math.max(cryptoOffset + crypto.length, offset + chunk.length);
            byte[] out = new byte[end - base];
            System.arraycopy(crypto, 0, out, cryptoOffset - base, crypto.length);
            System.arraycopy(chunk, 0, out, offset - base, chunk.length);
            crypto = out;
            cryptoOffset = base;
        }
    }

    static Reply parseReply(byte[] data, Keys keys, byte[] odcid) {
        if (data.length < 1) return null;
        int first = data[0] & 0xff;
        Reply reply = new Reply();
        if ((first & 0x80) == 0) {
            reply.kind = Reply.KIND_SHORT;
            return reply;
        }
        if (data.length < 7) return null;
        int version = u32(data, 1);
        if (version == 0) {
            reply.kind = Reply.KIND_VN;
            return reply;
        }
        if (version != VERSION_1) return null;
        int type = (first & 0x30) >>> 4;
        int pos = 5;
        int dcidLen = data[pos++] & 0xff;
        if (dcidLen > MAX_CID || pos + dcidLen >= data.length) return null;
        pos += dcidLen;
        int scidLen = data[pos++] & 0xff;
        if (scidLen > MAX_CID || pos + scidLen > data.length) return null;
        pos += scidLen;
        if (type == 3) { // Retry
            if (data.length - pos < TAG_LEN) return null;
            int tagAt = data.length - TAG_LEN;
            try {
                byte[] expected = retryTag(odcid, data, tagAt);
                reply.kind = Reply.KIND_RETRY;
                reply.retryAuthenticated =
                        Arrays.equals(expected, Arrays.copyOfRange(data, tagAt, data.length));
                return reply;
            } catch (GeneralSecurityException e) {
                return null;
            }
        }
        if (type != 0) return null; // 0-RTT and Handshake need keys this probe does not have
        byte[] plain = openInitial(data, keys.serverKey, keys.serverIv, keys.serverHp);
        if (plain == null) return null;
        reply.kind = Reply.KIND_INITIAL;
        parseFrames(plain, reply);
        return reply;
    }

    // Removes header protection and AEAD from one server Initial; null if it
    // does not open under these keys or is malformed.
    static byte[] openInitial(byte[] data, SecretKeySpec key, byte[] iv, SecretKeySpec hp) {
        if (data.length < 7) return null;
        int first = data[0] & 0xff;
        if ((first & 0x80) == 0) return null;
        if (u32(data, 1) != VERSION_1) return null;
        if (((first & 0x30) >>> 4) != 0) return null;
        int pos = 5;
        int dcidLen = data[pos++] & 0xff;
        if (dcidLen > MAX_CID || pos + dcidLen > data.length) return null;
        pos += dcidLen;
        if (pos >= data.length) return null;
        int scidLen = data[pos++] & 0xff;
        if (scidLen > MAX_CID || pos + scidLen > data.length) return null;
        pos += scidLen;
        int[] next = new int[1];
        long tokenLen = readVarint(data, pos, next);
        if (tokenLen < 0) return null;
        pos = next[0];
        if (tokenLen > data.length - pos) return null;
        pos += (int) tokenLen;
        long length = readVarint(data, pos, next);
        if (length < 0) return null;
        int pnOffset = next[0];
        long packetEnd = pnOffset + length;
        if (length < TAG_LEN + 1 || packetEnd > data.length) return null;
        int end = (int) packetEnd;
        int sampleAt = pnOffset + 4;
        if (sampleAt + 16 > end) return null;
        byte[] mask;
        try {
            mask = aesEcb(hp, Arrays.copyOfRange(data, sampleAt, sampleAt + 16));
        } catch (GeneralSecurityException e) {
            return null;
        }
        int firstOpen = first ^ (mask[0] & 0x0f);
        int pnLen = (firstOpen & 0x03) + 1;
        if (pnOffset + pnLen > end) return null;
        byte[] header = Arrays.copyOfRange(data, 0, pnOffset + pnLen);
        header[0] = (byte) firstOpen;
        long pn = 0;
        for (int i = 0; i < pnLen; i++) {
            header[pnOffset + i] = (byte) (data[pnOffset + i] ^ mask[1 + i]);
            pn = (pn << 8) | (header[pnOffset + i] & 0xff);
        }
        int ctStart = pnOffset + pnLen;
        if (end - ctStart < TAG_LEN) return null;
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, nonce(iv, pn)));
            cipher.updateAAD(header);
            return cipher.doFinal(data, ctStart, end - ctStart);
        } catch (GeneralSecurityException e) {
            return null;
        }
    }

    static void parseFrames(byte[] plain, Reply reply) {
        int pos = 0;
        int[] next = new int[1];
        while (pos < plain.length) {
            long type = readVarint(plain, pos, next);
            if (type < 0) return;
            pos = next[0];
            if (type == 0x00) continue; // PADDING
            if (type == 0x01) continue; // PING
            if (type == 0x02 || type == 0x03) { // ACK
                long largest = readVarint(plain, pos, next);
                if (largest < 0) return;
                pos = next[0];
                long delay = readVarint(plain, pos, next);
                if (delay < 0) return;
                pos = next[0];
                long rangeCount = readVarint(plain, pos, next);
                if (rangeCount < 0) return;
                pos = next[0];
                long firstRange = readVarint(plain, pos, next);
                if (firstRange < 0) return;
                pos = next[0];
                for (long i = 0; i < rangeCount; i++) {
                    long gap = readVarint(plain, pos, next);
                    if (gap < 0) return;
                    pos = next[0];
                    long range = readVarint(plain, pos, next);
                    if (range < 0) return;
                    pos = next[0];
                }
                if (type == 0x03) {
                    for (int i = 0; i < 3; i++) {
                        long v = readVarint(plain, pos, next);
                        if (v < 0) return;
                        pos = next[0];
                    }
                }
                continue;
            }
            if (type == 0x06) { // CRYPTO
                long offset = readVarint(plain, pos, next);
                if (offset < 0) return;
                pos = next[0];
                long len = readVarint(plain, pos, next);
                if (len < 0) return;
                pos = next[0];
                if (len > plain.length - pos || offset > 65536) return;
                reply.pushCrypto((int) offset, Arrays.copyOfRange(plain, pos, pos + (int) len));
                pos += (int) len;
                continue;
            }
            if (type == 0x1c || type == 0x1d) { // CONNECTION_CLOSE
                long code = readVarint(plain, pos, next);
                if (code < 0) return;
                pos = next[0];
                if (type == 0x1c) {
                    long frameType = readVarint(plain, pos, next);
                    if (frameType < 0) return;
                    pos = next[0];
                }
                long reasonLen = readVarint(plain, pos, next);
                if (reasonLen < 0) return;
                pos = next[0];
                if (reasonLen > plain.length - pos) return;
                reply.closeCode = code;
                return; // the close is the outcome
            }
            if (type == 0x07) { // NEW_TOKEN
                long len = readVarint(plain, pos, next);
                if (len < 0) return;
                pos = next[0];
                if (len > plain.length - pos) return;
                pos += (int) len;
                continue;
            }
            // Unknown frame in an Initial: stop here; the packet still answered.
            return;
        }
    }

    static final class Keys {
        SecretKeySpec clientKey;
        SecretKeySpec clientHp;
        byte[] clientIv;
        SecretKeySpec serverKey;
        SecretKeySpec serverHp;
        byte[] serverIv;

        static Keys derive(byte[] dcid) throws GeneralSecurityException {
            byte[] initial = hkdfExtract(SALT_V1, dcid);
            byte[] client = hkdfExpandLabel(initial, "client in", EMPTY, 32);
            byte[] server = hkdfExpandLabel(initial, "server in", EMPTY, 32);
            Keys keys = new Keys();
            keys.clientKey = new SecretKeySpec(hkdfExpandLabel(client, "quic key", EMPTY, 16), "AES");
            keys.clientIv = hkdfExpandLabel(client, "quic iv", EMPTY, 12);
            keys.clientHp = new SecretKeySpec(hkdfExpandLabel(client, "quic hp", EMPTY, 16), "AES");
            keys.serverKey = new SecretKeySpec(hkdfExpandLabel(server, "quic key", EMPTY, 16), "AES");
            keys.serverIv = hkdfExpandLabel(server, "quic iv", EMPTY, 12);
            keys.serverHp = new SecretKeySpec(hkdfExpandLabel(server, "quic hp", EMPTY, 16), "AES");
            return keys;
        }
    }

    static byte[] hkdfExtract(byte[] salt, byte[] ikm) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(salt, "HmacSHA256"));
        return mac.doFinal(ikm);
    }

    // HKDF-Expand-Label with an empty context (RFC 8446 section 7.1). Every
    // length here fits one SHA-256 block, so one HMAC iteration is enough.
    static byte[] hkdfExpandLabel(byte[] secret, String label, byte[] context, int length)
            throws GeneralSecurityException {
        byte[] full = ("tls13 " + label).getBytes(StandardCharsets.US_ASCII);
        ByteArrayOutputStream info = new ByteArrayOutputStream();
        info.write((length >>> 8) & 0xff);
        info.write(length & 0xff);
        info.write(full.length);
        info.write(full, 0, full.length);
        info.write(context.length);
        info.write(context, 0, context.length);
        info.write(1);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret, "HmacSHA256"));
        byte[] okm = mac.doFinal(info.toByteArray());
        return Arrays.copyOf(okm, length);
    }

    static byte[] nonce(byte[] iv, long pn) {
        byte[] nonce = Arrays.copyOf(iv, iv.length);
        for (int i = 0; i < 8; i++) nonce[nonce.length - 1 - i] ^= (byte) ((pn >>> (8 * i)) & 0xff);
        return nonce;
    }

    static byte[] aesEcb(SecretKeySpec key, byte[] block) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/ECB/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(block);
    }

    // The Retry integrity tag of RFC 9001 section 5.8: AEAD over the original
    // destination connection ID and the Retry packet without its tag.
    static byte[] retryTag(byte[] odcid, byte[] retry, int tagOffset) throws GeneralSecurityException {
        ByteArrayOutputStream pseudo = new ByteArrayOutputStream();
        pseudo.write(odcid.length);
        pseudo.write(odcid, 0, odcid.length);
        pseudo.write(retry, 0, tagOffset);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(RETRY_KEY, "AES"),
                new GCMParameterSpec(128, RETRY_NONCE));
        cipher.updateAAD(pseudo.toByteArray());
        return cipher.doFinal();
    }

    static byte[] clientInitial(Keys keys, byte[] dcid, byte[] scid, byte[] hello, long pn)
            throws GeneralSecurityException {
        ByteArrayOutputStream frames = new ByteArrayOutputStream();
        frames.write(0x06); // CRYPTO
        writeVarint(frames, 0);
        writeVarint(frames, hello.length);
        frames.write(hello, 0, hello.length);
        return initialPacket(keys.clientKey, keys.clientIv, keys.clientHp, dcid, scid,
                frames.toByteArray(), pn, DATAGRAM);
    }

    // One protected Initial datagram: header, packet number, sealed frames,
    // header protection. targetSize pads with PADDING frames; 0 leaves the
    // packet its own size (used for server replies in tests).
    static byte[] initialPacket(SecretKeySpec key, byte[] iv, SecretKeySpec hp, byte[] dcid, byte[] scid,
            byte[] frames, long pn, int targetSize) throws GeneralSecurityException {
        int headerFixed = 1 + 4 + 1 + dcid.length + 1 + scid.length + 1; // token length 0
        int padLen = 0;
        for (int i = 0; i < 4; i++) {
            int lengthValue = PN_LEN + frames.length + padLen + TAG_LEN;
            int total = headerFixed + varintLen(lengthValue) + lengthValue;
            if (targetSize <= 0 || total >= targetSize) break;
            padLen += targetSize - total;
        }
        int lengthValue = PN_LEN + frames.length + padLen + TAG_LEN;
        ByteArrayOutputStream header = new ByteArrayOutputStream();
        header.write(0xC0 | (PN_LEN - 1)); // long header, Initial, fixed bit
        writeU32(header, VERSION_1);
        header.write(dcid.length);
        header.write(dcid, 0, dcid.length);
        header.write(scid.length);
        header.write(scid, 0, scid.length);
        header.write(0); // token length
        writeVarint(header, lengthValue);
        int pnOffset = header.size();
        for (int i = PN_LEN - 1; i >= 0; i--) header.write((int) ((pn >>> (8 * i)) & 0xff));
        byte[] aad = header.toByteArray();
        byte[] payload = new byte[frames.length + padLen];
        System.arraycopy(frames, 0, payload, 0, frames.length);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce(iv, pn)));
        cipher.updateAAD(aad);
        byte[] sealed = cipher.doFinal(payload);
        byte[] packet = new byte[aad.length + sealed.length];
        System.arraycopy(aad, 0, packet, 0, aad.length);
        System.arraycopy(sealed, 0, packet, aad.length, sealed.length);
        int sampleAt = pnOffset + 4;
        if (sampleAt + 16 > packet.length) throw new GeneralSecurityException("short packet");
        byte[] mask = aesEcb(hp, Arrays.copyOfRange(packet, sampleAt, sampleAt + 16));
        packet[0] ^= (byte) (mask[0] & 0x0f);
        for (int i = 0; i < PN_LEN; i++) packet[pnOffset + i] ^= mask[1 + i];
        return packet;
    }

    // A browser-shaped ClientHello for a QUIC CRYPTO frame: TLS 1.3 only, h3 in
    // ALPN, an empty legacy session id (RFC 9001 section 8.4 forbids the TCP
    // compatibility value), and the quic_transport_parameters extension an
    // endpoint requires (RFC 9000 section 7.4.1). The X25519 share is random:
    // only the Initial keys are needed to read the reply, and any 32 bytes are a
    // valid public key to the server.
    static byte[] clientHello(String host, byte[] scid) {
        ByteArrayOutputStream exts = new ByteArrayOutputStream();
        if (!isIpLiteral(host)) {
            byte[] name = host.getBytes(StandardCharsets.US_ASCII);
            ByteArrayOutputStream sni = new ByteArrayOutputStream();
            writeU16(sni, name.length + 3);
            sni.write(0); // host_name
            writeU16(sni, name.length);
            sni.write(name, 0, name.length);
            writeExtension(exts, 0x0000, sni.toByteArray());
        }
        // supported_groups: x25519, secp256r1, secp384r1
        writeExtension(exts, 0x000a,
                new byte[]{0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18});
        // signature_algorithms: the browser list over QUIC (rsa_pkcs1_sha1 last)
        writeExtension(exts, 0x000d, new byte[]{
                0x00, 0x12,
                0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05,
                0x05, 0x01, 0x08, 0x06, 0x06, 0x01, 0x02, 0x01});
        // supported_versions: TLS 1.3
        writeExtension(exts, 0x002b, new byte[]{0x02, 0x03, 0x04});
        byte[] share = new byte[32];
        RANDOM.nextBytes(share);
        ByteArrayOutputStream keyShare = new ByteArrayOutputStream();
        writeU16(keyShare, 4 + share.length);
        writeU16(keyShare, 0x001d);
        writeU16(keyShare, share.length);
        keyShare.write(share, 0, share.length);
        writeExtension(exts, 0x0033, keyShare.toByteArray());
        // ALPN: h3
        writeExtension(exts, 0x0010, new byte[]{0x00, 0x03, 0x02, 'h', '3'});
        // quic_transport_parameters
        writeExtension(exts, 0x0039, transportParameters(scid));

        ByteArrayOutputStream body = new ByteArrayOutputStream();
        writeU16(body, 0x0303);
        byte[] random = new byte[32];
        RANDOM.nextBytes(random);
        body.write(random, 0, 32);
        body.write(0); // legacy_session_id: empty in QUIC
        writeU16(body, 6); // cipher suites: TLS_AES_128_GCM_SHA256, AES_256_GCM_SHA384, CHACHA20
        writeU16(body, 0x1301);
        writeU16(body, 0x1302);
        writeU16(body, 0x1303);
        body.write(1);
        body.write(0); // compression: null
        byte[] extBytes = exts.toByteArray();
        writeU16(body, extBytes.length);
        body.write(extBytes, 0, extBytes.length);
        byte[] bodyBytes = body.toByteArray();
        ByteArrayOutputStream hello = new ByteArrayOutputStream();
        hello.write(0x01); // ClientHello
        hello.write((bodyBytes.length >>> 16) & 0xff);
        hello.write((bodyBytes.length >>> 8) & 0xff);
        hello.write(bodyBytes.length & 0xff);
        hello.write(bodyBytes, 0, bodyBytes.length);
        return hello.toByteArray();
    }

    // The browser transport-parameter set, plus the client's own source
    // connection ID, which an endpoint requires (RFC 9000 section 18.2).
    static byte[] transportParameters(byte[] scid) {
        long[][] params = {
                {0x01, 30000},       // max_idle_timeout
                {0x03, 1472},        // max_udp_payload_size
                {0x04, 15728640},    // initial_max_data
                {0x05, 6291456},     // initial_max_stream_data_bidi_local
                {0x06, 6291456},     // initial_max_stream_data_bidi_remote
                {0x07, 6291456},     // initial_max_stream_data_uni
                {0x08, 100},         // initial_max_streams_bidi
                {0x09, 103},         // initial_max_streams_uni
                {0x0e, 2},           // active_connection_id_limit
        };
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (long[] p : params) {
            writeVarint(out, p[0]);
            writeVarint(out, varintLen(p[1]));
            writeVarint(out, p[1]);
        }
        writeVarint(out, 0x0f); // initial_source_connection_id
        writeVarint(out, scid.length);
        out.write(scid, 0, scid.length);
        return out.toByteArray();
    }

    static boolean isIpLiteral(String host) {
        if (host.indexOf(':') >= 0) return true;
        boolean digit = true;
        for (int i = 0; i < host.length(); i++) {
            char ch = host.charAt(i);
            if ((ch < '0' || ch > '9') && ch != '.') {
                digit = false;
                break;
            }
        }
        return digit && host.length() > 0;
    }

    static void writeExtension(ByteArrayOutputStream out, int type, byte[] body) {
        writeU16(out, type);
        writeU16(out, body.length);
        out.write(body, 0, body.length);
    }

    static void writeU16(ByteArrayOutputStream out, int value) {
        out.write((value >>> 8) & 0xff);
        out.write(value & 0xff);
    }

    static void writeU32(ByteArrayOutputStream out, int value) {
        out.write((value >>> 24) & 0xff);
        out.write((value >>> 16) & 0xff);
        out.write((value >>> 8) & 0xff);
        out.write(value & 0xff);
    }

    static int u32(byte[] data, int pos) {
        return ((data[pos] & 0xff) << 24) | ((data[pos + 1] & 0xff) << 16)
                | ((data[pos + 2] & 0xff) << 8) | (data[pos + 3] & 0xff);
    }

    static int varintLen(long value) {
        if (value < 64) return 1;
        if (value < 16384) return 2;
        if (value < (1L << 30)) return 4;
        return 8;
    }

    static void writeVarint(ByteArrayOutputStream out, long value) {
        if (value < 64) {
            out.write((int) value);
        } else if (value < 16384) {
            out.write((int) (0x40 | (value >>> 8)));
            out.write((int) (value & 0xff));
        } else if (value < (1L << 30)) {
            out.write((int) (0x80 | (value >>> 24)));
            out.write((int) ((value >>> 16) & 0xff));
            out.write((int) ((value >>> 8) & 0xff));
            out.write((int) (value & 0xff));
        } else {
            out.write((int) (0xc0 | (value >>> 56)));
            for (int i = 6; i >= 0; i--) out.write((int) ((value >>> (8 * i)) & 0xff));
        }
    }

    // Returns -1 if the varint does not fit; next[0] is set to the byte after it.
    static long readVarint(byte[] data, int pos, int[] next) {
        if (pos >= data.length) return -1;
        int first = data[pos] & 0xff;
        int width = 1 << (first >>> 6);
        if (pos + width > data.length) return -1;
        long value = first & 0x3f;
        for (int i = 1; i < width; i++) value = (value << 8) | (data[pos + i] & 0xff);
        next[0] = pos + width;
        return value;
    }

    static byte[] hex(String text) {
        String digits = text.replaceAll("[^0-9a-fA-F]", "");
        byte[] out = new byte[digits.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(digits.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }
}
