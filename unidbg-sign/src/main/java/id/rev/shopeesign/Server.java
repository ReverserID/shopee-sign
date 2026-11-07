package id.rev.shopeesign;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
 import com.github.unidbg.arm.backend.Unicorn2Factory;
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

         // UnicornBackend's bundled libunicorn_java.so is unloadable on Linux
         // (undefined helper_div_i32 family); use the Dynarmic backend instead.
         emulator = AndroidEmulatorBuilder.for64Bit()
                 .setProcessName("com.shopee.lite.id")
                 .addBackendFactory(new Unicorn2Factory(true))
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
        if (System.getenv("SKIP_ANTIPATCH") == null) {
            patchAntiEmu(m);
        } else {
            System.err.println("[ok] anti-emu patch SKIPPED (SKIP_ANTIPATCH set)");
        }
        if (System.getenv("INIT_SHPSSDK") != null) {
            try {
                initShpssdk();
            } catch (Throwable t) {
                System.err.println("[init warn] " + t);
            }
        }
    }

    private void initShpssdk() {
        // Mock SHPSSDK.Builder(context).appId(...).build() — needed for Lite's
        // native sign to produce non-null output. Context comes from our JNI mock.
        DvmClass ctxClass = vm.resolveClass("android/content/Context");
        DvmObject<?> ctx = ctxClass.newObject(null);
        DvmClass sdk = vm.resolveClass("com/shopee/shpssdk/SHPSSDK");
        DvmClass builderClass = vm.resolveClass("com/shopee/shpssdk/SHPSSDK$Builder");
        DvmObject<?> builder = builderClass.newObject(ctx);
        // Builder.appId(13)
        try { builderClass.callJniMethodObject(emulator, "appId(I)Lcom/shopee/shpssdk/SHPSSDK$Builder;", builder, 13); } catch (Throwable t) { System.err.println("[init] appId " + t); }
        // Builder.build()
        builderClass.callJniMethod(emulator, "build()V", builder);
        System.err.println("[ok] SHPSSDK.Builder.build() invoked");
    }

    private volatile String lastSignErr;

    public String sign(String url, byte[] body) {
        if (body == null) body = new byte[0];
        ByteArray urlArr = new ByteArray(vm, url.getBytes(StandardCharsets.UTF_8));
        ByteArray bodyArr = new ByteArray(vm, body);
        DvmObject<?> ret = null;
        lastSignErr = null;
        try {
            ret = signClass.callStaticJniMethodObject(
                    emulator, "vuwuuwvw([B[B)Ljava/lang/String;", urlArr, bodyArr);
        } catch (Throwable t) {
            java.io.StringWriter sw = new java.io.StringWriter();
            t.printStackTrace(new java.io.PrintWriter(sw));
            lastSignErr = sw.toString();
            System.err.println("[sign error] " + lastSignErr);
        }
        return ret == null ? null : (String) ret.getValue();
    }

    public String getLastSignError() { return lastSignErr; }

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
        // 0x19446c: `blr x8` = CallObjectMethodV (anti-emu stack trace check)
        // Replace with `mov x0, #0` to skip the JNI call and return null gracefully
        // without breaking the actual signing logic in the rest of the function.
        byte[] mov_x0_0 = new byte[]{
            (byte)0x00, (byte)0x00, (byte)0x80, (byte)0xd2  // mov x0, #0
        };
        emulator.getBackend().mem_write(base + 0x19446c, mov_x0_0);
        System.err.println("[ok] patched anti-emu @0x" + Long.toHexString(base + 0x19446c) + " (mov x0,#0; skip CallObjectMethodV)");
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

    private static final java.io.ByteArrayOutputStream STDERR_BUF = new java.io.ByteArrayOutputStream(1024 * 1024);

    public static void main(String[] args) throws Exception {
        java.io.PrintStream origErr = System.err;
        System.setErr(new java.io.PrintStream(new java.io.OutputStream() {
            @Override public void write(int b) { origErr.write(b); synchronized (STDERR_BUF) { STDERR_BUF.write(b); if (STDERR_BUF.size() > 900_000) { byte[] cur = STDERR_BUF.toByteArray(); STDERR_BUF.reset(); STDERR_BUF.write(cur, cur.length - 500_000, 500_000); } } }
            @Override public void write(byte[] b, int o, int l) { origErr.write(b, o, l); synchronized (STDERR_BUF) { STDERR_BUF.write(b, o, l); if (STDERR_BUF.size() > 900_000) { byte[] cur = STDERR_BUF.toByteArray(); STDERR_BUF.reset(); STDERR_BUF.write(cur, cur.length - 500_000, 500_000); } } }
        }, true));
        int port = args.length > 0 ? Integer.parseInt(args[0]) : 28882;
        String apk = args.length > 1 ? args[1] : null;
         Server srv = apk == null ? new Server() : new Server(apk);

         HttpServer http = HttpServer.create(new InetSocketAddress(port), 0);
         http.createContext("/status", (HttpExchange ex) -> reply(ex, 200, "{\"ready\":true}"));
        http.createContext("/sign", (HttpExchange ex) -> {
            try {
                String bodyS = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                String url = extract(bodyS, "url");
                String b64 = extract(bodyS, "body_b64");
                byte[] body = (b64 == null || b64.isEmpty()) ? new byte[0] : Base64.getDecoder().decode(b64);
                synchronized (srv) {
                    String json = srv.sign(url, body);
                    String err = srv.getLastSignError();
                    if (json != null) {
                        reply(ex, 200, "{\"ok\":true,\"raw\":" + quote(json) + "}");
                    } else {
                        reply(ex, 200, "{\"ok\":false,\"raw\":null,\"err\":" + quote(err) + "}");
                    }
                }
            } catch (Throwable t) {
                t.printStackTrace();
                reply(ex, 500, "{\"ok\":false,\"error\":" + quote(t.toString()) + "}");
            }
        });
        http.createContext("/debug", (HttpExchange ex) -> {
            synchronized (STDERR_BUF) {
                byte[] b = STDERR_BUF.toByteArray();
                int tail = Math.min(b.length, 20_000);
                reply(ex, 200, "{\"len\":" + b.length + ",\"tail\":" + quote(new String(b, b.length - tail, tail, StandardCharsets.UTF_8)) + "}");
            }
        });
        http.start();
        System.err.println("[ok] unidbg sign server on 127.0.0.1:" + port);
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
