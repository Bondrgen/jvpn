import javax.crypto.*;
import javax.crypto.spec.*;
import javax.swing.*;
import java.awt.*;
import java.awt.event.*;
import java.io.IOException;
import java.nio.file.Files;
import java.security.*;
import com.southernstorm.noise.protocol.CipherState;
import com.southernstorm.noise.protocol.CipherStatePair;
import com.southernstorm.noise.protocol.HandshakeState;
import com.southernstorm.noise.protocol.Noise;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.Base64;
import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.net.*;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicLong;

import static java.lang.foreign.ValueLayout.*;

/** Java 22+, Windows x64, wintun.dll, Administrator huquqi kerak. */
public class Vpn {
    static final String NAME = "JVPN", SERVER_IP = "10.8.0.1", CLIENT_IP = "10.8.0.2";
    static JTextArea logArea;
    static volatile Tunnel tunnel;

    static void log(String s) { SwingUtilities.invokeLater(() -> logArea.append(s + "\n")); }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(Vpn::ui);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> { if (tunnel != null) tunnel.stop(); }));
    }

    static void ui() {
        var mode = new JComboBox<>(new String[]{"Klient", "Server"});
        var host = new JTextField();
        var key = new JTextField();
        var port = new JTextField("51820");
        var allowKey = new JTextField();
        var allowButton = new JButton("Ruxsat berish");
        var pass = new JPasswordField();
        var button = new JButton("Ulash");
        var form = new JPanel(new GridLayout(0, 2, 6, 6));
        form.add(new JLabel("Rejim")); form.add(mode);
        form.add(new JLabel("Server IP (klient uchun)")); form.add(host);
        form.add(new JLabel("Server ochiq kaliti (klient uchun)")); form.add(key);
        form.add(new JLabel("UDP port")); form.add(port);
        form.add(new JLabel("Parol (kamida 16 belgi)")); form.add(pass);
        form.add(new JLabel("Klientga ruxsat (uning kaliti)")); form.add(allowKey);
        form.add(new JLabel()); form.add(allowButton);
        form.add(new JLabel()); form.add(button);
        allowButton.addActionListener(e -> {
            log(allow(allowKey.getText()));
            allowKey.setText("");
        });
        logArea = new JTextArea(12, 45);
        logArea.setEditable(false);

        button.addActionListener(e -> {
            button.setEnabled(false);
            boolean server = mode.getSelectedIndex() == 1;
            String h = host.getText().trim(), p = port.getText().trim(), k = key.getText().trim();
            char[] pw = pass.getPassword();
            new Thread(() -> {
                try {
                    if (tunnel != null) {
                        tunnel.stop();
                        tunnel = null;
                        log("To'xtatildi.");
                    } else {
                        if (pw.length < 16) throw new IllegalArgumentException("Parol juda qisqa");
                        if (!server && h.isEmpty()) throw new IllegalArgumentException("Server IP kiriting");
                        if (!server && k.isEmpty()) throw new IllegalArgumentException("Server ochiq kalitini kiriting");
                        tunnel = new Tunnel(server, h, Integer.parseInt(p), pw, k);
                        tunnel.start();
                    }
                } catch (Throwable ex) {
                    log("Xato: " + ex.getMessage());
                    if (tunnel != null) tunnel.stop();
                    tunnel = null;
                }
                SwingUtilities.invokeLater(() -> {
                    button.setText(tunnel == null ? "Ulash" : "To'xtatish");
                    button.setEnabled(true);
                });
            }).start();
        });

        var f = new JFrame("Java VPN");
        f.add(form, BorderLayout.NORTH);
        f.add(new JScrollPane(logArea));
        f.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        f.pack();
        f.setVisible(true);
    }

    // PATH ga tayanmasdan, PowerShell'ni Windows papkasidan topadi
    static String powershell() {
        Path exe = Path.of(System.getenv().getOrDefault("SystemRoot", "C:\\Windows"),
                "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
        return java.nio.file.Files.exists(exe) ? exe.toString() : "powershell";
    }

    static String ps(String command) throws Exception {
        var p = new ProcessBuilder(powershell(), "-NoProfile", "-NonInteractive", "-Command",
                "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; $ErrorActionPreference='Stop'; " + command).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
        if (p.waitFor() != 0) throw new IOException(out);
        return out;
    }

    // ---- yordamchilar ----
    static final SecureRandom RANDOM = new SecureRandom();
    static final String NOISE_NAME = "NoisePSK_IK_25519_ChaChaPoly_SHA256";
    static final byte[] PROLOGUE = "JVPN-v3".getBytes(StandardCharsets.US_ASCII);
    static final int MAX_CLIENTS = 10;

    static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        var b = ByteBuffer.allocate(n);
        for (byte[] p : parts) b.put(p);
        return b.array();
    }

    static byte[] randomBytes(int n) { byte[] b = new byte[n]; RANDOM.nextBytes(b); return b; }

    static byte[] sha256(byte[]... parts) throws GeneralSecurityException {
        var md = MessageDigest.getInstance("SHA-256");
        for (byte[] p : parts) md.update(p);
        return md.digest();
    }

    static byte[] hmac(byte[] key, byte[]... parts) throws GeneralSecurityException {
        var m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(key, "HmacSHA256"));
        for (byte[] p : parts) m.update(p);
        return m.doFinal();
    }

    static String hex(byte[] b) {
        var s = new StringBuilder();
        for (byte x : b) s.append(String.format("%02x", x));
        return s.toString();
    }

    static byte[] unhex(String h) {
        byte[] b = new byte[h.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(h.substring(2 * i, 2 * i + 2), 16);
        return b;
    }

    static final boolean WINDOWS = System.getProperty("os.name", "").toLowerCase().contains("win");
    static Path dataDir;

    /**
     * Kalitlar va klientlar ro'yxati papkasi. Windows'da %ProgramData%\\JVPN: faqat SYSTEM va Administrators
     * o'qiy va yoza oladi (oddiy foydalanuvchi jarayonlari kira olmaydi). Papka egasi ishonchsiz bo'lsa, ishga tushmaydi.
     */
    static synchronized Path appDir() {
        if (dataDir != null) return dataDir;
        if (!WINDOWS) return dataDir = Path.of(System.getProperty("user.home"), "JVPN"); // Linux / sinov
        Path dir = Path.of(System.getenv().getOrDefault("ProgramData", "C:\\ProgramData"), "JVPN");
        try {
            boolean existed = Files.exists(dir);
            Files.createDirectories(dir);
            if (existed) verifyOwners(dir);
            String root = System.getenv().getOrDefault("SystemRoot", "C:\\Windows");
            var pb = new ProcessBuilder(root + "\\System32\\icacls.exe", dir.toString(), "/inheritance:r", "/grant:r",
                    "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F").redirectErrorStream(true);
            var proc = pb.start();
            String out = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
            if (proc.waitFor() != 0) throw new IOException("icacls: " + out);
            migrateLegacy(dir);
        } catch (Exception e) {
            throw new IllegalStateException("Ma'lumotlar papkasi xavfsiz emas yoki yaratilmadi (" + dir + "): " + e.getMessage(), e);
        }
        return dataDir = dir;
    }

    /** Papka va undagi fayllarning egasi SYSTEM yoki Administrators bo'lishi shart (SID bo'yicha, til farq qilmaydi). */
    static void verifyOwners(Path dir) throws Exception {
        String d = dir.toString().replace("'", "''");
        try {
            ps("$t=@('S-1-5-18','S-1-5-32-544'); $bad=@(); "
                    + "foreach($p in @('" + d + "')+@(Get-ChildItem -LiteralPath '" + d + "' -Force | Select-Object -ExpandProperty FullName)) "
                    + "{ $s=(Get-Acl -LiteralPath $p).GetOwner([Security.Principal.SecurityIdentifier]).Value; if($t -notcontains $s){$bad+=$p} }; "
                    + "if($bad){ throw ('Ishonchsiz egasi: ' + ($bad -join ', ') + ' - ularni ochirib tashlang') }");
        } catch (Exception e) {
            if (e.getMessage() != null && e.getMessage().contains("Ishonchsiz egasi")) throw e;
            log("Ogohlantirish: papka egasini tekshirib bo'lmadi: " + e.getMessage());
        }
    }

    /** Eski joylashuvdan (%APPDATA%\\JVPN) kalitlar va ro'yxatlarni ko'chiradi, eski nusxalarni o'chiradi. */
    static void migrateLegacy(Path dir) throws IOException {
        Path old = Path.of(System.getenv().getOrDefault("APPDATA", System.getProperty("user.home")), "JVPN");
        if (!Files.isDirectory(old)) return;
        for (String n : new String[]{"server.key", "client.key", "allowed.txt", "clients.txt"}) {
            Path f = old.resolve(n);
            if (!Files.exists(f)) continue;
            if (!Files.exists(dir.resolve(n))) Files.write(dir.resolve(n), Files.readAllBytes(f));
            Files.delete(f);
        }
    }

    /** Klient ochiq kaliti (base64) ni ruxsat ro'yxatiga (allowed.txt) qo'shadi; server qayta ishga tushirilmaydi. */
    static String allow(String keyText) {
        try {
            String k = keyText.replaceAll("\\s+", "");
            if (Base64.getDecoder().decode(k).length != 32) return "Kalit noto'g'ri (32 bayt bo'lishi kerak)";
            Path f = appDir().resolve("allowed.txt");
            Files.createDirectories(f.getParent());
            if (Files.exists(f) && Files.readAllLines(f).stream().anyMatch(l -> l.trim().startsWith(k))) return "Bu klient allaqachon ruxsat etilgan";
            Files.writeString(f, k + "\n", java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND);
            return "Klientga ruxsat berildi";
        } catch (Exception e) {
            return "Kalit noto'g'ri yoki saqlanmadi: " + e.getMessage();
        }
    }

    /** Doimiy 32 baytli maxfiy kalit: birinchi ishga tushishda yaratiladi (eski 64 baytli fayllar ham mos). */
    static byte[] loadKey(String file) throws IOException {
        Path f = appDir().resolve(file);
        if (Files.exists(f)) return Arrays.copyOf(Files.readAllBytes(f), 32);
        byte[] k = randomBytes(32);
        Files.createDirectories(f.getParent());
        Files.write(f, k);
        return k;
    }

    static byte[] pubOf(byte[] priv) throws GeneralSecurityException {
        var d = Noise.createDH("25519");
        d.setPrivateKey(priv, 0);
        byte[] p = new byte[32];
        d.getPublicKey(p, 0);
        return p;
    }

    /** Noise handshake holati (kutubxona): IK naqshi, parol esa boshidan aralashtiriladi (NoisePSK). */
    static HandshakeState newHs(int role, byte[] priv, byte[] remotePub, byte[] psk) throws Exception {
        var hs = new HandshakeState(NOISE_NAME, role);
        hs.setPrologue(PROLOGUE, 0, PROLOGUE.length);
        hs.setPreSharedKey(psk, 0, 32);
        hs.getLocalKeyPair().setPrivateKey(priv, 0);
        if (role == HandshakeState.INITIATOR) hs.getRemotePublicKey().setPublicKey(remotePub, 0);
        hs.start();
        return hs;
    }

    // IP paket yordamchilari (10.8.0.x tarmog'i)
    static boolean inVpn(byte[] p, int off) { return (p[off] & 255) == 10 && (p[off + 1] & 255) == 8 && p[off + 2] == 0; }

    /** Klient yuborgan paketning manba manzili unga berilgan manzil bo'lishi shart. */
    static boolean srcOk(byte[] p, int slot) {
        return p.length >= 20 && (p[0] >> 4) == 4 && inVpn(p, 12) && (p[15] & 255) == slot;
    }

    /** Paket manzili bo'yicha klient raqami (2..11), aks holda -1. */
    static int dstSlot(byte[] p) {
        if (p.length < 20 || (p[0] >> 4) != 4 || !inVpn(p, 16)) return -1;
        int s = p[19] & 255;
        return s >= 2 && s < 2 + MAX_CLIENTS ? s : -1;
    }

    /** Bitta sessiya. Paket: [maskalangan hisoblagich 8][shifrlangan matn + tag]; uzunlik 128 ga karrali + 24. */
    static class Session {
        static final long RESERVED = 1L << 62;
        final CipherState send, recv;
        final SecretKey sendHk, recvHk;
        final long created = System.currentTimeMillis();
        long counter, top, window;

        Session(CipherStatePair pair) throws GeneralSecurityException {
            send = pair.getSender();
            recv = pair.getReceiver();
            sendHk = headerKey(send);
            recvHk = headerKey(recv);
        }

        // Sarlavha kaliti: transport kaliti bilan, ajratilgan nonce'da yorliqni shifrlash natijasi (ikki tomonda bir xil)
        static SecretKey headerKey(CipherState cs) throws GeneralSecurityException {
            byte[] out = new byte[32];
            cs.setNonce(RESERVED);
            cs.encryptWithAd(null, "JVPN-header-key!".getBytes(StandardCharsets.US_ASCII), 0, out, 0, 16);
            return new SecretKeySpec(out, 0, 16, "AES");
        }

        // Hisoblagichni yashirish uchun niqob: shifrlangan matnning birinchi 16 baytidan olinadi
        static byte[] mask(SecretKey hk, byte[] d, int off) throws GeneralSecurityException {
            var e = Cipher.getInstance("AES/ECB/NoPadding");
            e.init(Cipher.ENCRYPT_MODE, hk);
            return e.doFinal(d, off, 16);
        }

        synchronized byte[] seal(byte[] data, int n) throws GeneralSecurityException {
            byte[] plain = new byte[(2 + n + 127) / 128 * 128]; // o'lchamni yashirish (padding)
            plain[0] = (byte) (n >> 8);
            plain[1] = (byte) n;
            System.arraycopy(data, 0, plain, 2, n);
            long c = counter++;
            byte[] ctr = ByteBuffer.allocate(8).putLong(c).array(), ct = new byte[plain.length + 16];
            send.setNonce(c);
            send.encryptWithAd(ctr, plain, 0, ct, 0, plain.length);
            byte[] m = mask(sendHk, ct, 0);
            for (int i = 0; i < 8; i++) ctr[i] ^= m[i];
            return concat(ctr, ct);
        }

        synchronized byte[] open(byte[] d, int len) {
            if (len < 8 + 16 + 128 || len % 128 != 24) return null;
            try {
                byte[] m = mask(recvHk, d, 8), ctr = new byte[8];
                for (int i = 0; i < 8; i++) ctr[i] = (byte) (d[i] ^ m[i]);
                long c = ByteBuffer.wrap(ctr).getLong();
                if (c < 0 || c >= RESERVED) return null;
                recv.setNonce(c);
                byte[] p = new byte[len - 8];
                int pn = recv.decryptWithAd(ctr, d, 8, p, 0, len - 8);
                if (!fresh(c)) return null;
                int n = ((p[0] & 255) << 8) | (p[1] & 255);
                return n > pn - 2 ? null : Arrays.copyOfRange(p, 2, 2 + n);
            } catch (GeneralSecurityException e) {
                return null;
            }
        }

        // Eski paketni qayta yuborish (replay) hujumidan himoya
        boolean fresh(long s) {
            if (s > top) {
                long diff = s - top;
                window = (diff >= 64 ? 0 : window << diff) | 1;
                top = s;
                return true;
            }
            long diff = top - s;
            if (diff >= 64 || (window & (1L << diff)) != 0) return false;
            window |= 1L << diff;
            return true;
        }
    }

    /** Serverdagi bitta klient: doimiy kaliti, unga berilgan raqam (manzil 10.8.0.<slot>) va sessiyalari. */
    static class Peer {
        final String id;
        final int slot;
        long lastTs;
        volatile Session cur, prev;
        final ArrayList<Session> pending = new ArrayList<>();
        volatile SocketAddress addr;

        Peer(String id, int slot, long lastTs) { this.id = id; this.slot = slot; this.lastTs = lastTs; }
    }

    static class Tunnel {
        static final long REKEY_MS = 5 * 60_000;
        final boolean server;
        final String host;
        final int port;
        final byte[] psk, myPriv, serverPub, mac1Key;
        volatile SocketAddress peer;               // klient: server manzili
        volatile Session cur, prev;                // klient
        final LinkedHashMap<Integer, HandshakeState> outstanding = new LinkedHashMap<>(); // klient
        boolean configured;
        final ConcurrentHashMap<String, Peer> peers = new ConcurrentHashMap<>();           // server
        final ConcurrentHashMap<Integer, Peer> bySlot = new ConcurrentHashMap<>();         // server
        volatile java.util.Set<String> allowed = java.util.Set.of();                       // server: ruxsat etilgan klient kalitlari (hex)
        String allowedSig = "";
        long lastAllowedCheck;
        final java.util.HashMap<String, Long> warned = new java.util.HashMap<>();
        volatile boolean running = true;
        DatagramSocket socket;
        Wintun tun;
        Thread tunThread, udpThread, pingThread;
        String bypassRoute;

        Tunnel(boolean server, String host, int port, char[] password, String keyB64) throws Exception {
            this(server, host, port, password, keyB64, null);
        }

        Tunnel(boolean server, String host, int port, char[] password, String keyB64, byte[] priv) throws Exception {
            this.server = server;
            this.host = host;
            this.port = port;
            myPriv = priv != null ? priv : loadKey(server ? "server.key" : "client.key");
            if (server) {
                serverPub = pubOf(myPriv);
                log("Server ochiq kaliti (klientlarga bering):\n" + Base64.getEncoder().encodeToString(serverPub));
                loadClients();
                migrateAllowed();
                reloadAllowed();
            } else {
                log("Klient ochiq kaliti (server egasiga bering):\n" + Base64.getEncoder().encodeToString(pubOf(myPriv)));
                serverPub = Base64.getDecoder().decode(keyB64.trim());
                if (serverPub.length != 32) throw new IllegalArgumentException("Server kaliti noto'g'ri");
            }
            mac1Key = sha256("mac1----".getBytes(StandardCharsets.US_ASCII), serverPub);
            // Parol Noise handshake'ga aralashtiriladi; tuz sifatida server kaliti ishlatiladi
            var spec = new PBEKeySpec(password, serverPub, 600_000, 256);
            psk = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        }

        // clients.txt: har qatorda "klient-kaliti slot oxirgi-vaqt"
        void loadClients() throws IOException {
            Path f = appDir().resolve("clients.txt");
            if (!Files.exists(f)) return;
            for (String line : Files.readAllLines(f)) {
                String[] a = line.trim().split(" ");
                if (a.length != 3) continue;
                var p = new Peer(a[0], Integer.parseInt(a[1]), Long.parseLong(a[2]));
                peers.put(p.id, p);
                bySlot.put(p.slot, p);
            }
        }

        // Eski versiyadan o'tishda: allowed.txt yo'q bo'lsa, ma'lum klientlardan yaratiladi
        void migrateAllowed() throws IOException {
            Path f = appDir().resolve("allowed.txt");
            if (Files.exists(f) || peers.isEmpty()) return;
            var sb = new StringBuilder("# avtomatik ko'chirilgan klientlar\n");
            for (Peer p : peers.values()) sb.append(Base64.getEncoder().encodeToString(unhex(p.id))).append('\n');
            Files.writeString(f, sb.toString());
        }

        // Ruxsat ro'yxatini (o'zgargan bo'lsa) qayta o'qiydi; olib tashlangan klientlar darhol uziladi
        void reloadAllowed() throws IOException {
            Path f = appDir().resolve("allowed.txt");
            String sig = Files.exists(f) ? Files.getLastModifiedTime(f).toMillis() + ":" + Files.size(f) : "";
            if (sig.equals(allowedSig)) return;
            allowedSig = sig;
            var now = new java.util.HashSet<String>();
            if (!sig.isEmpty()) for (String line : Files.readAllLines(f)) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) continue;
                try {
                    byte[] k = Base64.getDecoder().decode(line.split("\\s+")[0]);
                    if (k.length == 32) now.add(hex(k)); else log("allowed.txt: noto'g'ri kalit uzunligi");
                } catch (IllegalArgumentException e) { log("allowed.txt: noto'g'ri qator: " + line); }
            }
            allowed = now;
            boolean changed = false;
            for (Peer p : peers.values()) if (!now.contains(p.id)) {
                peers.remove(p.id);
                bySlot.remove(p.slot);
                changed = true;
                log("Klient olib tashlandi: 10.8.0." + p.slot);
            }
            if (changed) saveClients();
        }

        synchronized void saveClients() throws IOException {
            var sb = new StringBuilder();
            for (Peer p : peers.values()) sb.append(p.id).append(' ').append(p.slot).append(' ').append(p.lastTs).append('\n');
            Files.createDirectories(appDir());
            Files.writeString(appDir().resolve("clients.txt"), sb.toString());
        }

        void start() throws Throwable {
            String remote = null;
            if (!server) {
                remote = InetAddress.getByName(host).getHostAddress();
                peer = new InetSocketAddress(remote, port);
            }
            socket = server ? new DatagramSocket(port) : new DatagramSocket();
            socket.setSoTimeout(500);
            tun = new Wintun(NAME);
            Thread.sleep(2000);
            ps("Set-NetIPInterface -InterfaceAlias JVPN -AddressFamily IPv4 -NlMtuBytes 1380");

            if (server) {
                ps("New-NetIPAddress -InterfaceAlias JVPN -IPAddress " + SERVER_IP + " -PrefixLength 24 -PolicyStore ActiveStore");
                ps("Set-NetIPInterface -InterfaceAlias JVPN -Forwarding Enabled");
                try {
                    try { ps("Remove-NetNat -Name JVPN -Confirm:$false"); } catch (Exception ignored) { }
                    ps("New-NetNat -Name JVPN -InternalIPInterfaceAddressPrefix 10.8.0.0/24");
                } catch (Exception ex) {
                    log("OGOHLANTIRISH: NAT yaratilmadi, klientlar internetga chiqa olmaydi (faqat serverga ulanadi).\n"
                            + "Sabab: Windows'da WinNAT yo'q. Yechim: Windows Pro'da Hyper-V ni yoqing va kompyuterni qayta ishga tushiring.\n"
                            + ex.getMessage());
                }
                try { ps("Remove-NetFirewallRule -DisplayName JVPN"); } catch (Exception ignored) { }
                ps("Remove-NetFirewallRule -DisplayName JVPN -ErrorAction SilentlyContinue; "
                        + "New-NetFirewallRule -DisplayName JVPN -Direction Inbound -Protocol UDP -LocalPort "
                        + port + " -Action Allow");
                log("Server ishga tushdi, UDP port " + port + " (ko'pi bilan " + MAX_CLIENTS + " klient)");
            } else {
                ps("$r = Find-NetRoute -RemoteIPAddress " + remote + " | Select-Object -Last 1; "
                        + "Remove-NetRoute -DestinationPrefix " + remote + "/32 -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue; "
                        + "New-NetRoute -DestinationPrefix " + remote + "/32 -InterfaceIndex $r.InterfaceIndex "
                        + "-NextHop $r.NextHop -PolicyStore ActiveStore");
                bypassRoute = remote + "/32";
                log("Serverga ulanilmoqda...");
            }

            tunThread = new Thread(this::fromTun);
            udpThread = new Thread(this::fromUdp);
            tunThread.start();
            udpThread.start();
            if (!server) {
                pingThread = new Thread(this::control);
                pingThread.start();
            }
        }

        // Klient: server bergan IP ni o'rnatib, trafikni tunnelga buradi (birinchi ulanishdan keyin)
        void configureClient(String ip) {
            if (configured) return;
            configured = true;
            new Thread(() -> {
                try {
                    ps("New-NetIPAddress -InterfaceAlias JVPN -IPAddress " + ip + " -PrefixLength 24 -PolicyStore ActiveStore");
                    for (String net : new String[]{"0.0.0.0/1", "128.0.0.0/1"})
                        ps("New-NetRoute -DestinationPrefix " + net
                                + " -InterfaceAlias JVPN -NextHop " + SERVER_IP + " -PolicyStore ActiveStore");
                    // IPv6 oqib ketmasligi uchun IPv6 trafikni tunnelga burib, tashlab yuboramiz
                    try {
                        ps("New-NetRoute -DestinationPrefix ::/1 -InterfaceAlias JVPN -PolicyStore ActiveStore; "
                                + "New-NetRoute -DestinationPrefix 8000::/1 -InterfaceAlias JVPN -PolicyStore ActiveStore");
                    } catch (Exception ex) { log("IPv6 to'silmadi: " + ex.getMessage()); }
                    ps("Set-DnsClientServerAddress -InterfaceAlias JVPN -ServerAddresses 1.1.1.1");
                    log("Tarmoq sozlandi, manzil: " + ip);
                } catch (Exception ex) { log("Tarmoqni sozlashda xato: " + ex.getMessage()); }
            }).start();
        }

        // Klient: ulanish, har 5 daqiqada kalitni yangilash va keepalive
        void control() {
            long lastHello = 0, lastPing = 0, nextPing = 10_000, started = System.currentTimeMillis();
            boolean warned = false;
            while (running) {
                try {
                    long now = System.currentTimeMillis();
                    Session s = cur;
                    if (s == null && !warned && now - started > 10_000) {
                        warned = true;
                        log("Javob yo'q: server IP, port, ochiq kalit yoki parol noto'g'ri bo'lishi mumkin "
                                + "(yoki serverda " + MAX_CLIENTS + " klient chegarasi to'lgan)");
                    }
                    if (s == null || now - s.created > REKEY_MS) {
                        if (now - lastHello > 3000) { sendHello(); lastHello = now; }
                    } else if (now - lastPing > nextPing) {
                        send(new byte[0], 0);
                        lastPing = now;
                        nextPing = 8_000 + RANDOM.nextInt(6_000);
                    }
                    Thread.sleep(500);
                } catch (InterruptedException e) {
                    return;
                } catch (Exception e) {
                    if (running) log("Handshake xatosi: " + e.getMessage());
                }
            }
        }

        // 1-xabar: Noise 1-xabari (104) + indeks (4) + mac1 (16) + tasodifiy to'ldirma; uzunlik 128k+124
        void sendHello() throws Exception {
            var hs = newHs(HandshakeState.INITIATOR, myPriv, serverPub, psk);
            byte[] ts = ByteBuffer.allocate(8).putLong(System.currentTimeMillis()).array(), buf = new byte[104];
            int n = hs.writeMessage(buf, 0, ts, 0, 8);
            byte[] idx = randomBytes(4);
            synchronized (outstanding) {
                outstanding.put(ByteBuffer.wrap(idx).getInt(), hs);
                if (outstanding.size() > 4) outstanding.remove(outstanding.keySet().iterator().next());
            }
            byte[] body = concat(Arrays.copyOf(buf, n), idx);
            byte[] m = concat(body, Arrays.copyOf(hmac(mac1Key, body), 16), randomBytes(128 * RANDOM.nextInt(4)));
            socket.send(new DatagramPacket(m, m.length, peer));
        }

        // Server: qimmat (X25519) handshake'lar uchun cheklov: umumiy (sekundiga 30, zaxira 60) va manba IP bo'yicha (10 soniyada 30)
        double tokens = 60;
        long lastRefill = System.currentTimeMillis(), lastLimitLog;
        final java.util.HashMap<String, long[]> perIp = new java.util.HashMap<>();

        boolean allowHandshake(SocketAddress from) {
            long now = System.currentTimeMillis();
            tokens = Math.min(60, tokens + (now - lastRefill) / 1000.0 * 30);
            lastRefill = now;
            String ip = from instanceof InetSocketAddress a ? a.getAddress().getHostAddress() : String.valueOf(from);
            if (perIp.size() > 4096) perIp.clear();
            long[] e = perIp.computeIfAbsent(ip, k -> new long[]{0, now});
            if (now - e[1] > 10_000) { e[0] = 0; e[1] = now; }
            if (tokens < 1 || ++e[0] > 30) {
                if (now - lastLimitLog > 10_000) { lastLimitLog = now; log("Handshake so'rovlari cheklandi (DoS himoyasi)"); }
                return false;
            }
            tokens--;
            return true;
        }

        // Server: 1-xabarni tekshiradi, klientga raqam beradi va Noise 2-xabari bilan javob beradi
        void onHello(byte[] d, int len, SocketAddress from) throws Exception {
            if (len < 124 || len % 128 != 124) return;
            byte[] body = Arrays.copyOf(d, 108);
            if (!MessageDigest.isEqual(Arrays.copyOf(hmac(mac1Key, body), 16), Arrays.copyOfRange(d, 108, 124))) return;
            if (!allowHandshake(from)) return; // DoS himoyasi: qimmat amallardan oldin
            var hs = newHs(HandshakeState.RESPONDER, myPriv, null, psk);
            byte[] ts = new byte[8], rs = new byte[32];
            try {
                if (hs.readMessage(d, 0, 104, ts, 0) != 8) return;
            } catch (GeneralSecurityException e) { return; } // parol yoki kalit noto'g'ri: jim
            hs.getRemotePublicKey().getPublicKey(rs, 0);
            String id = hex(rs);
            long t = ByteBuffer.wrap(ts).getLong();
            reloadAllowed();
            if (!allowed.contains(id)) {
                long nowMs = System.currentTimeMillis();
                Long w = warned.get(id);
                if (w == null || nowMs - w > 60_000) {
                    warned.put(id, nowMs);
                    log("Ruxsatsiz klient so'rovi. Ruxsat berish uchun shu kalitni kiriting:\n" + Base64.getEncoder().encodeToString(rs));
                }
                return;
            }
            Peer p = peers.get(id);
            if (p == null) {
                int slot = 0;
                for (int i = 2; i < 2 + MAX_CLIENTS && slot == 0; i++) if (!bySlot.containsKey(i)) slot = i;
                if (slot == 0) { log("Yangi klient rad etildi: " + MAX_CLIENTS + " klient chegarasi to'lgan"); return; }
                p = new Peer(id, slot, 0);
                peers.put(id, p);
                bySlot.put(slot, p);
                log("Yangi klient ro'yxatga olindi: 10.8.0." + slot);
            }
            if (t <= p.lastTs) { log("Eski vaqt belgisi rad etildi (klient soati orqada yoki xabar takrorlandi)"); return; }
            p.lastTs = t;
            saveClients();
            byte[] m2 = new byte[52];
            int n = hs.writeMessage(m2, 0, new byte[]{10, 8, 0, (byte) p.slot}, 0, 4);
            p.pending.add(new Session(hs.split()));
            if (p.pending.size() > 4) p.pending.remove(0);
            byte[] reply = concat(Arrays.copyOfRange(d, 104, 108), Arrays.copyOf(m2, n), randomBytes(128 * RANDOM.nextInt(4)));
            socket.send(new DatagramPacket(reply, reply.length, from));
        }

        // 2-xabar: indeks (4) + Noise 2-xabari (52) + tasodifiy to'ldirma; uzunlik 128k+56
        void onReply(byte[] d, int len) throws Exception {
            if (len < 56 || len % 128 != 56) return;
            HandshakeState hs;
            synchronized (outstanding) { hs = outstanding.remove(ByteBuffer.wrap(d, 0, 4).getInt()); }
            if (hs == null) return;
            byte[] ipb = new byte[4];
            try {
                if (hs.readMessage(d, 4, 52, ipb, 0) != 4) return;
            } catch (GeneralSecurityException e) {
                if (cur == null) log("Server tasdiqlanmadi: javob noto'g'ri");
                return;
            }
            boolean first = cur == null;
            prev = cur;
            cur = new Session(hs.split());
            synchronized (outstanding) { outstanding.clear(); }
            if (first) {
                String ip = (ipb[0] & 255) + "." + (ipb[1] & 255) + "." + (ipb[2] & 255) + "." + (ipb[3] & 255);
                log("Ulandi! (server tasdiqlandi), manzil: " + ip);
                if (tun != null) configureClient(ip);
            }
        }

        // Klient: server paketini qabul qilish
        void onDataClient(byte[] d, int len) {
            byte[] p = null;
            Session s = cur;
            if (s != null) p = s.open(d, len);
            if (p == null && prev != null) p = prev.open(d, len);
            if (p == null || p.length == 0) return;
            try { tun.send(p); } catch (Throwable ex) { if (running) log("TUN yozishda xato: " + ex); }
        }

        // Server: paketni klientlardan biriniki deb topadi (avval oxirgi manzili mos kelganini sinaydi)
        byte[] tryPeer(Peer pe, byte[] d, int len, SocketAddress from) {
            Session s = pe.cur;
            byte[] p = s == null ? null : s.open(d, len);
            if (p == null && pe.prev != null) {
                p = pe.prev.open(d, len);
                if (p != null) return p; // eski kalit: manzilni yangilamaymiz
            }
            if (p == null) {
                // yangi sessiya birinchi to'g'ri paket kelganda faollashadi
                for (Session ps : new ArrayList<>(pe.pending)) {
                    p = ps.open(d, len);
                    if (p != null) {
                        pe.pending.remove(ps);
                        pe.prev = pe.cur;
                        pe.cur = ps;
                        if (s == null) log("Klient ulandi: 10.8.0." + pe.slot + " (" + from + ")");
                        break;
                    }
                }
            }
            if (p != null) pe.addr = from;
            return p;
        }

        void onDataServer(byte[] d, int len, SocketAddress from) {
            Peer hit = null;
            byte[] p = null;
            for (int pass = 0; pass < 2 && p == null; pass++)
                for (Peer pe : peers.values()) {
                    if (from.equals(pe.addr) != (pass == 0)) continue;
                    p = tryPeer(pe, d, len, from);
                    if (p != null) { hit = pe; break; }
                }
            if (p == null) return;
            if (p.length == 0) { sendTo(hit, new byte[0], 0); return; }
            if (!srcOk(p, hit.slot)) return;                       // soxta manba manzili
            if (inVpn(p, 16) && (p[19] & 255) != 1) return;         // klientlar bir-biridan ajratilgan
            try { tun.send(p); } catch (Throwable ex) { if (running) log("TUN yozishda xato: " + ex); }
        }

        void fromTun() {
            try {
                while (running) {
                    byte[] packet = tun.receive();
                    if (packet == null || packet.length < 20 || (packet[0] >> 4) != 4) continue;
                    if (server) {
                        Peer pe = bySlot.get(dstSlot(packet));
                        if (pe != null) sendTo(pe, packet, packet.length);
                    } else {
                        send(packet, packet.length);
                    }
                }
            } catch (Throwable ex) { log("TUN xatosi: " + ex); }
        }

        void send(byte[] data, int n) { transmit(cur, peer, data, n); }

        void sendTo(Peer pe, byte[] data, int n) { transmit(pe.cur, pe.addr, data, n); }

        void transmit(Session s, SocketAddress to, byte[] data, int n) {
            if (s == null || to == null) return;
            try {
                byte[] out = s.seal(data, n);
                socket.send(new DatagramPacket(out, out.length, to));
            } catch (Exception ex) {
                if (running) log("Yuborishda xato: " + ex.getMessage());
            }
        }

        void fromUdp() {
            var d = new DatagramPacket(new byte[65535], 65535);
            while (running) {
                try {
                    if (server && System.currentTimeMillis() - lastAllowedCheck > 5_000) {
                        lastAllowedCheck = System.currentTimeMillis();
                        reloadAllowed();
                    }
                    d.setLength(65535);
                    socket.receive(d);
                    int len = d.getLength();
                    byte[] b = d.getData();
                    switch (len % 128) { // xabar turi uzunlikdan aniqlanadi
                        case 24 -> { if (server) onDataServer(b, len, d.getSocketAddress()); else onDataClient(b, len); }
                        case 124 -> { if (server) onHello(b, len, d.getSocketAddress()); }
                        case 56 -> { if (!server) onReply(b, len); }
                        default -> { }
                    }
                } catch (SocketTimeoutException ignored) {
                    // kutish tugadi
                } catch (Throwable ex) {
                    if (running) log("Qabulda xato: " + ex.getMessage());
                }
            }
        }

        synchronized void stop() {
            running = false;
            try {
                if (pingThread != null) pingThread.interrupt();
                if (tunThread != null) tunThread.join();
                if (udpThread != null) udpThread.join();
                if (socket != null) socket.close();
                if (tun != null) { tun.close(); tun = null; }
                if (bypassRoute != null) {
                    ps("Remove-NetRoute -DestinationPrefix " + bypassRoute + " -Confirm:$false");
                    bypassRoute = null;
                }
                if (server) {
                    try { ps("Remove-NetNat -Name JVPN -Confirm:$false"); } catch (Exception ignored) { }
                    try { ps("Remove-NetFirewallRule -DisplayName JVPN"); } catch (Exception ignored) { }
                }
            } catch (Exception ex) { if (ex.getMessage() != null) log("To'xtatishda xato: " + ex.getMessage()); }
        }
    }

    /** wintun.dll bilan ishlash (virtual tarmoq adapteri). */
    static class Wintun {
        final Linker linker = Linker.nativeLinker();
        final SymbolLookup dll = SymbolLookup.libraryLookup(extractDll(), Arena.global());
        final MethodHandle closeAdapter, endSession, receivePacket, release, allocate, sendPacket, wait;
        final MemorySegment adapter, session, event;
        final MemorySegment size = Arena.global().allocate(JAVA_INT);

        // jar ichidagi wintun.dll ni Program Files\\JVPN ga chiqaradi: u yerga faqat administrator yoza oladi.
        // Yuklashdan oldin SHA-256 jar ichidagi nusxa bilan solishtiriladi.
        static Path extractDll() {
            try (var in = Vpn.class.getResourceAsStream("/wintun.dll")) {
                byte[] data = in.readAllBytes();
                String pf = System.getenv().getOrDefault("ProgramW6432", System.getenv().getOrDefault("ProgramFiles", "C:\\Program Files"));
                Path dir = Path.of(pf, "JVPN"), file = dir.resolve("wintun.dll");
                byte[] want = sha256(data);
                Files.createDirectories(dir);
                if (!Files.exists(file) || !MessageDigest.isEqual(sha256(Files.readAllBytes(file)), want)) Files.write(file, data);
                if (!MessageDigest.isEqual(sha256(Files.readAllBytes(file)), want)) throw new IOException("wintun.dll tekshiruvdan o'tmadi");
                return file;
            } catch (Exception e) {
                throw new IllegalStateException("wintun.dll tayyorlanmadi (administrator huquqi kerak): " + e.getMessage(), e);
            }
        }

        Wintun(String name) throws Throwable {
            var create = fn("WintunCreateAdapter", FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, ADDRESS));
            var startSession = fn("WintunStartSession", FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_INT));
            var getEvent = fn("WintunGetReadWaitEvent", FunctionDescriptor.of(ADDRESS, ADDRESS));
            closeAdapter = fn("WintunCloseAdapter", FunctionDescriptor.ofVoid(ADDRESS));
            endSession = fn("WintunEndSession", FunctionDescriptor.ofVoid(ADDRESS));
            receivePacket = fn("WintunReceivePacket", FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS));
            release = fn("WintunReleaseReceivePacket", FunctionDescriptor.ofVoid(ADDRESS, ADDRESS));
            allocate = fn("WintunAllocateSendPacket", FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_INT));
            sendPacket = fn("WintunSendPacket", FunctionDescriptor.ofVoid(ADDRESS, ADDRESS));
            wait = linker.downcallHandle(
                    SymbolLookup.libraryLookup("kernel32.dll", Arena.global()).find("WaitForSingleObject").orElseThrow(),
                    FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT));
            var wide = Arena.global().allocateFrom(name, StandardCharsets.UTF_16LE);
            adapter = (MemorySegment) create.invoke(wide, wide, MemorySegment.NULL);
            if (adapter.address() == 0) throw new IOException("Adapter yaratilmadi (Administrator sifatida oching)");
            session = (MemorySegment) startSession.invoke(adapter, 0x400000);
            if (session.address() == 0) throw new IOException("Wintun sessiyasi ochilmadi");
            event = (MemorySegment) getEvent.invoke(session);
        }

        MethodHandle fn(String name, FunctionDescriptor d) {
            return linker.downcallHandle(dll.find(name).orElseThrow(), d);
        }

        byte[] receive() throws Throwable {
            var p = (MemorySegment) receivePacket.invoke(session, size);
            if (p.address() == 0) {
                int ignored = (int) wait.invoke(event, 250);
                return null;
            }
            byte[] data = p.reinterpret(size.get(JAVA_INT, 0)).toArray(JAVA_BYTE);
            release.invoke(session, p);
            return data;
        }

        void send(byte[] data) throws Throwable {
            var p = (MemorySegment) allocate.invoke(session, data.length);
            if (p.address() == 0) return;
            MemorySegment.copy(data, 0, p.reinterpret(data.length), JAVA_BYTE, 0, data.length);
            sendPacket.invoke(session, p);
        }

        void close() {
            try {
                endSession.invoke(session);
                closeAdapter.invoke(adapter);
            } catch (Throwable ex) { log("Adapterni yopishda xato: " + ex); }
        }
    }
}
