package id.rev.shopeesign;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.dvm.DalvikModule;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.memory.Memory;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.Base64;

public class Server {

    private final AndroidEmulator emulator;
    private final VM vm;
    private final DvmClass signClass;

    public Server() throws Exception {
        this(null);
    }

    public Server(String apkPath) throws Exception {
        File libshpssdk = extractResource("/libs/libshpssdk.so");
        File libcpp = extractResource("/libs/libc++_shared.so");

        emulator = AndroidEmulatorBuilder.for64Bit()
                .setProcessName("com.shopee.id")
                .build();
        Memory memory = emulator.getMemory();
        memory.setLibraryResolver(new AndroidResolver(23));
        if (apkPath != null) {
            System.err.println("[ok] loading apk dex: " + apkPath);
            vm = emulator.createDalvikVM(new File(apkPath));
        } else {
            vm = emulator.createDalvikVM((File) null);
        }
        vm.setJni(new ShopeeJni(vm));
        // NO ProxyClassFactory — forces all JNI calls through ShopeeJni so we can
        // substitute stack traces and other anti-emu checks.

        // load deps first
        if (libcpp != null && libcpp.exists()) {
            DalvikModule mcpp = vm.loadLibrary(libcpp, false);
            mcpp.callJNI_OnLoad(emulator);
        }
        DalvikModule m = vm.loadLibrary(libshpssdk, true);
        m.callJNI_OnLoad(emulator);
        Module module = m.getModule();
        System.err.println("[ok] libshpssdk base=0x" + Long.toHexString(module.base) + " size=0x" + Long.toHexString(module.size));

        signClass = vm.resolveClass("com/shopee/shpssdk/wvvvuwwu");
        patchAntiEmu(m);
    }

    public String sign(String url, byte[] body) {
        if (body == null) body = new byte[0];
        ByteArray urlArr = new ByteArray(vm, url.getBytes(StandardCharsets.UTF_8));
        ByteArray bodyArr = new ByteArray(vm, body);
        DvmObject<?> ret = null;
        try {
            ret = signClass.callStaticJniMethodObject(
                    emulator, "vuwuuwvw([B[B)Ljava/lang/String;", urlArr, bodyArr);
        } catch (Throwable t) {
            System.err.println("[sign error]");
            t.printStackTrace(System.err);
        }
        return ret == null ? null : (String) ret.getValue();
    }

    /**
     * The stack-trace / anti-emulation helper lives at libshpssdk.so+0xd7184
     * (prologue: stp x28, x27, [sp, #-0x60]!). It calls Throwable.getStackTrace()
     * then StackTraceElement.toString() on each frame and matches strings. Under
     * unidbg both Throwable and StackTraceElement are unregistered so the vm bails.
     * We patch the function entry with "mov x0, #0; ret" so it unconditionally
     * returns 0 and the signer continues. This produces a sign payload whose
     * stack-trace-dependent field is zeroed; server-side acceptance of that is
     * what we're testing.
     */
    private void patchAntiEmu(DalvikModule mod) {
        long base = mod.getModule().base;
        // mov x0, #0 : d2800000, ret : d65f03c0
        byte[] stub = new byte[]{
            (byte)0x00, (byte)0x00, (byte)0x80, (byte)0xd2,
            (byte)0xc0, (byte)0x03, (byte)0x5f, (byte)0xd6,
        };
        emulator.getBackend().mem_write(base + 0xd7184, stub);
        System.err.println("[ok] patched anti-emu @0x" + Long.toHexString(base + 0xd7184));
    }

    private static File extractResource(String name) throws IOException {
        try (InputStream in = Server.class.getResourceAsStream(name)) {
            if (in == null) return null;
            File tmp = File.createTempFile("ushop_", name.substring(name.lastIndexOf('/') + 1));
            tmp.deleteOnExit();
            try (OutputStream out = new FileOutputStream(tmp)) {
                in.transferTo(out);
            }
            return tmp;
        }
    }

    public static void main(String[] args) throws Exception {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : 28882;
        String apk = args.length > 1 ? args[1] : null;
        preloadNativeLibs();
        Server srv = apk == null ? new Server() : new Server(apk);

        HttpServer http = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        http.createContext("/status", (HttpExchange ex) -> reply(ex, 200,
                "{\"ready\":true,\"engine\":\"unidbg\",\"port\":" + port + "}"));
        http.createContext("/sign", (HttpExchange ex) -> {
            try {
                String bodyS = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                String url = extract(bodyS, "url");
                String b64 = extract(bodyS, "body_b64");
                byte[] body = (b64 == null || b64.isEmpty()) ? new byte[0] : Base64.getDecoder().decode(b64);
                synchronized (srv) {
                    String json = srv.sign(url, body);
                    reply(ex, 200, "{\"ok\":true,\"raw\":" + quote(json) + "}");
                }
            } catch (Throwable t) {
                t.printStackTrace();
                reply(ex, 500, "{\"ok\":false,\"error\":" + quote(t.toString()) + "}");
            }
        });
        http.start();
        System.err.println("[ok] unidbg sign server on 127.0.0.1:" + port);
    }

    /** Best-effort explicit load of unidbg native backends before Unicorn initializes. */
    private static void preloadNativeLibs() {
        String[] candidates = {
            "/app/natives/linux_64/libunicorn_java.so",
            "/app/natives/linux_64/libdynarmic.so",
            System.getProperty("user.dir") + "/natives/linux_64/libunicorn_java.so",
        };
        System.err.println("[native] os=" + System.getProperty("os.name") + "/" + System.getProperty("os.arch")
                + " tmpdir=" + System.getProperty("java.io.tmpdir"));
        for (String p : candidates) {
            try {
                if (new java.io.File(p).isFile()) { System.load(p); System.err.println("[native] preloaded " + p); }
            } catch (Throwable t) { System.err.println("[native] preload failed " + p + ": " + t.getMessage()); }
        }
        for (String p : new String[]{"/usr/lib/x86_64-linux-gnu/libstdc++.so.6", "/lib/x86_64-linux-gnu/libc.so.6"}) {
            System.err.println("[native] exists " + p + " = " + new java.io.File(p).exists());
        }
    }
    private static void reply(HttpExchange ex, int code, String body) throws IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.sendResponseHeaders(code, b.length);
        try (OutputStream o = ex.getResponseBody()) { o.write(b); }
    }

    private static String extract(String json, String key) {
        String needle = "\"" + key + "\"";
        int k = json.indexOf(needle);
        if (k < 0) return null;
        int colon = json.indexOf(':', k);
        if (colon < 0) return null;
        int i = colon + 1;
        while (i < json.length() && Character.isWhitespace(json.charAt(i))) i++;
        if (i >= json.length() || json.charAt(i) != '"') return null;
        StringBuilder sb = new StringBuilder();
        for (int j = i + 1; j < json.length(); j++) {
            char c = json.charAt(j);
            if (c == '\\' && j + 1 < json.length()) { sb.append(json.charAt(++j)); }
            else if (c == '"') return sb.toString();
            else sb.append(c);
        }
        return null;
    }

    private static String quote(String s) {
        if (s == null) return "null";
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        return sb.append('"').toString();
    }
}
