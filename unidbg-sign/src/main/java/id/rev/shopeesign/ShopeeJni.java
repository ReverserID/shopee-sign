package id.rev.shopeesign;

import com.github.unidbg.linux.android.dvm.AbstractJni;
import com.github.unidbg.linux.android.dvm.BaseVM;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.VarArg;
import com.github.unidbg.linux.android.dvm.VaList;
import com.github.unidbg.linux.android.dvm.DvmField;
import com.github.unidbg.linux.android.dvm.DvmMethod;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;

public class ShopeeJni extends AbstractJni {

    // ---- DvmMethod / DvmField dispatch variants (unidbg calls these, not the String ones) ----
    @Override public DvmObject<?> callStaticObjectMethod(BaseVM vm, DvmClass c, DvmMethod m, VarArg a) { return callStatic(vm, c, m.getSignature(), a, null); }
    @Override public DvmObject<?> callStaticObjectMethodV(BaseVM vm, DvmClass c, DvmMethod m, VaList a) { return callStatic(vm, c, m.getSignature(), null, a); }
    @Override public DvmObject<?> getObjectField(BaseVM vm, DvmObject<?> o, DvmField f) { return getObjectField(vm, o, f.toString()); }
    @Override public int getIntField(BaseVM vm, DvmObject<?> o, DvmField f) { return getIntField(vm, o, f.toString()); }
    @Override public long getLongField(BaseVM vm, DvmObject<?> o, DvmField f) { return getLongField(vm, o, f.toString()); }


    private final com.github.unidbg.linux.android.dvm.VM vm;

    public ShopeeJni(com.github.unidbg.linux.android.dvm.VM vm) { this.vm = vm; }

    private static volatile byte[] CACHED_LITE_CERT;
    static byte[] loadLiteCert() {
        byte[] c = CACHED_LITE_CERT;
        if (c != null) return c;
        try (java.io.InputStream in = ShopeeJni.class.getResourceAsStream("/libs/lite_cert.der")) {
            if (in == null) return new byte[0];
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            in.transferTo(out);
            c = out.toByteArray();
            CACHED_LITE_CERT = c;
            return c;
        } catch (Throwable t) {
            System.err.println("[loadLiteCert] " + t);
            return new byte[0];
        }
    }

    private static DvmObject<?>[] mockFrames(BaseVM vm) {
        DvmClass el = vm.resolveClass("java/lang/StackTraceElement");
        return new DvmObject<?>[]{
            el.newObject("dalvik.system.VMStack.getThreadStackTrace(Native Method)"),
            el.newObject("java.lang.Thread.getStackTrace(Thread.java:1736)"),
            el.newObject("com.shopee.shpssdk.wvvvuwwu.vuwuuwvw(Native Method)"),
            el.newObject("com.shopee.shpssdk.SHPSSDK.requestDefense(SHPSSDK.java:294)"),
            el.newObject("com.shopee.app.network.antifraud.b.intercept(SourceFile:136)"),
            el.newObject("okhttp3.internal.http.RealInterceptorChain.proceed(RealInterceptorChain.java:109)"),
            el.newObject("java.lang.Thread.run(Thread.java:1012)"),
        };
    }

    private static class PackageInfoObj extends DvmObject<Void> {
        public PackageInfoObj(DvmClass dvmClass) { super(dvmClass, null); }
    }
    private static class AppInfoObj extends DvmObject<Void> {
        public AppInfoObj(DvmClass dvmClass) { super(dvmClass, null); }
    }

    private AppInfoObj appInfoObj;
    private PackageInfoObj pkgInfoObj;

    private AppInfoObj getAppInfoObj() {
        if (appInfoObj == null) {
            appInfoObj = new AppInfoObj(vm.resolveClass("android/content/pm/ApplicationInfo"));
        }
        return appInfoObj;
    }

    private PackageInfoObj getPkgInfoObj() {
        if (pkgInfoObj == null) {
            pkgInfoObj = new PackageInfoObj(vm.resolveClass("android/content/pm/PackageInfo"));
        }
        return pkgInfoObj;
    }

    // -------- callStaticObjectMethod --------
    @Override
    public DvmObject<?> callStaticObjectMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        return callStatic(vm, dvmClass, signature, varArg, null);
    }

    @Override
    public DvmObject<?> callStaticObjectMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        return callStatic(vm, dvmClass, signature, null, vaList);
    }

    private DvmObject<?> callStatic(BaseVM vm, DvmClass dvmClass, String signature, VarArg va, VaList vl) {
        // vuwuuuvv(int key, Object arg): SDK state dispatcher. Key 74 = AppsFlyer UID
        // (case 48: AppsFlyerLib.getInstance().getAppsFlyerUID). Return the real UID
        // from APPSFLYER_UID env when present so the envelope carries device identity.
        // Key 78 has no case in the 2-arg switch (app also gets null) -> fall through.
        if (signature.contains("wvvvuwwu->vuwuuuvv(ILjava/lang/Object;)")) {
            int key = Integer.MIN_VALUE;
            try { key = (va != null) ? va.getIntArg(0) : vl.getIntArg(0); } catch (Throwable ignored) {}
            System.err.println("[OPCALL] vuwuuuvv key=" + key);
            if (key == 74) {
                String uid = System.getenv("APPSFLYER_UID");
                if (uid != null && !uid.isEmpty()) {
                    System.err.println("[OPCALL] vuwuuuvv(74) -> AppsFlyer UID from env");
                    return new com.github.unidbg.linux.android.dvm.StringObject(vm, uid);
                }
            }
            return null;
        }
        if (!signature.contains("vuwuuwvw") && (signature.contains("wvvvuwwu->") || signature.contains("wvvvuvvv") || signature.contains("wwuwuvvwv")
                || signature.contains("vwwuwuwvu") || signature.contains("uuuwuwwwv"))) {
             StringBuilder sb = new StringBuilder("[OPCALL] ").append(signature).append(" args=[");
            try {
                 int key = Integer.MIN_VALUE;
                 try { key = (va != null) ? va.getIntArg(0) : vl.getIntArg(0); } catch (Throwable ignored) {}
                 sb.append("key=").append(key == Integer.MIN_VALUE ? "?" : key).append(',');
                 for (int i = 0; i < 3; i++) {
                     try { Object o = (va != null) ? va.getObjectArg(i) : vl.getObjectArg(i); sb.append(o == null ? "null" : abbreviate(o)); sb.append(','); }
                     catch (Throwable ignored) { break; }
                 }
             } catch (Throwable ignored) {}
             sb.append(']');
             System.err.println(sb.toString());
             return null;
        }
        switch (signature) {
            case "android/app/ActivityThread->currentActivityThread()Landroid/app/ActivityThread;":
                return vm.resolveClass("android/app/ActivityThread").newObject(null);
            case "android/os/Looper->getMainLooper()Landroid/os/Looper;":
                return vm.resolveClass("android/os/Looper").newObject(null);
            case "android/os/Looper->myLooper()Landroid/os/Looper;":
                return vm.resolveClass("android/os/Looper").newObject(null);
            case "java/util/UUID->randomUUID()Ljava/util/UUID;":
                return vm.resolveClass("java/util/UUID").newObject(java.util.UUID.randomUUID());
            case "java/security/MessageDigest->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;": {
                String alg = strArg(va, vl, 0);
                try {
                    java.security.MessageDigest md = java.security.MessageDigest.getInstance(alg);
                    System.err.println("[JCE] MessageDigest.getInstance(" + alg + ")");
                    return vm.resolveClass("java/security/MessageDigest").newObject(md);
                } catch (Throwable t) { System.err.println("[JCE-FAIL] MD " + alg + ": " + t); return null; }
            }
            case "javax/crypto/Cipher->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;": {
                String t = strArg(va, vl, 0);
                try {
                    javax.crypto.Cipher c = javax.crypto.Cipher.getInstance(t);
                    System.err.println("[JCE] Cipher.getInstance(" + t + ")");
                    return vm.resolveClass("javax/crypto/Cipher").newObject(c);
                } catch (Throwable e) { System.err.println("[JCE-FAIL] Cipher " + t + ": " + e); return null; }
            }
            case "javax/crypto/Mac->getInstance(Ljava/lang/String;)Ljavax/crypto/Mac;": {
                String alg = strArg(va, vl, 0);
                try {
                    javax.crypto.Mac m = javax.crypto.Mac.getInstance(alg);
                    System.err.println("[JCE] Mac.getInstance(" + alg + ")");
                    return vm.resolveClass("javax/crypto/Mac").newObject(m);
                } catch (Throwable e) { System.err.println("[JCE-FAIL] Mac " + alg + ": " + e); return null; }
            }
            default:
                System.err.println("[JNI-UNRESOLVED callStatic] sig=" + signature);
                return super.callStaticObjectMethod(vm, dvmClass, signature, (VarArg) null);
        }
    }
    private static String strArg(VarArg va, VaList vl, int idx) {
        if (va != null) { DvmObject<?> o = va.getObjectArg(idx); return o == null ? null : String.valueOf(o.getValue()); }
        if (vl != null) { DvmObject<?> o = vl.getObjectArg(idx); return o == null ? null : String.valueOf(o.getValue()); }
        return null;
    }
    private static String abbreviate(Object o) {
        try {
            Object v = (o instanceof DvmObject) ? ((DvmObject<?>) o).getValue() : o;
            if (v instanceof byte[]) { byte[] b = (byte[]) v; StringBuilder sb = new StringBuilder("byte[" + b.length + "]="); for (int i = 0; i < Math.min(b.length, 16); i++) sb.append(String.format("%02x", b[i])); return sb.toString(); }
            String s = String.valueOf(v);
            return s.length() > 80 ? s.substring(0, 80) + "...(len=" + s.length() + ")" : s;
        } catch (Throwable t) { return String.valueOf(o); }
    }

    private DvmObject<?> callJceInstance(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg va, VaList vl) {
        try {
            Object engine = dvmObject.getValue();
            if (signature.contains("MessageDigest->update")) {
                java.security.MessageDigest md = (java.security.MessageDigest) engine;
                byte[] b = rawBytes(va, vl);
                if (b != null) { md.update(b); System.err.println("[JCE] MD.update len=" + b.length); }
                return null;
            }
            if (signature.contains("MessageDigest->digest")) {
                java.security.MessageDigest md = (java.security.MessageDigest) engine;
                byte[] out = md.digest();
                System.err.println("[JCE] MD.digest -> len=" + out.length + " head=" + hexPreview(out));
                return new com.github.unidbg.linux.android.dvm.array.ByteArray(vm, out);
            }
            if (signature.contains("Mac->init")) {
                javax.crypto.Mac m = (javax.crypto.Mac) engine;
                byte[] kb = kbytes(objArg(va, vl, 0));
                if (kb != null) { m.init(new javax.crypto.spec.SecretKeySpec(kb, m.getAlgorithm())); System.err.println("[JCE] Mac.init keylen=" + kb.length); }
                return null;
            }
            if (signature.contains("Mac->update")) {
                javax.crypto.Mac m = (javax.crypto.Mac) engine;
                byte[] b = rawBytes(va, vl);
                if (b != null) m.update(b);
                return null;
            }
            if (signature.contains("Mac->doFinal")) {
                javax.crypto.Mac m = (javax.crypto.Mac) engine;
                byte[] out = m.doFinal();
                System.err.println("[JCE] Mac.doFinal -> len=" + out.length + " head=" + hexPreview(out));
                return new com.github.unidbg.linux.android.dvm.array.ByteArray(vm, out);
            }
            if (signature.contains("Cipher->init")) {
                javax.crypto.Cipher c = (javax.crypto.Cipher) engine;
                int mode = intArg(va, vl, 0);
                byte[] kb = kbytes(objArg(va, vl, 1));
                if (kb != null) { c.init(mode, new javax.crypto.spec.SecretKeySpec(kb, "AES")); System.err.println("[JCE] Cipher.init mode=" + mode + " keylen=" + kb.length); }
                return null;
            }
            if (signature.contains("Cipher->doFinal")) {
                javax.crypto.Cipher c = (javax.crypto.Cipher) engine;
                byte[] b = rawBytes(va, vl);
                byte[] out = (b == null) ? c.doFinal() : c.doFinal(b);
                System.err.println("[JCE] Cipher.doFinal in=" + (b == null ? -1 : b.length) + " out=" + out.length);
                return new com.github.unidbg.linux.android.dvm.array.ByteArray(vm, out);
            }
        } catch (Throwable t) { System.err.println("[JCE-ERR] " + signature + ": " + t); }
        return null;
    }

    private static byte[] rawBytes(VarArg va, VaList vl) {
        Object o = objArg(va, vl, 0);
        if (o instanceof byte[]) return (byte[]) o;
        return null;
    }
    private static Object objArg(VarArg va, VaList vl, int idx) {
        try {
            if (va != null) { DvmObject<?> o = va.getObjectArg(idx); return o == null ? null : o.getValue(); }
            if (vl != null) { DvmObject<?> o = vl.getObjectArg(idx); return o == null ? null : o.getValue(); }
        } catch (Throwable ignored) {}
        return null;
    }
    private static byte[] kbytes(Object k) {
        if (k instanceof byte[]) return (byte[]) k;
        if (k instanceof DvmObject) { Object v = ((DvmObject<?>) k).getValue(); if (v instanceof byte[]) return (byte[]) v; }
        return null;
    }
    private static int intArg(VarArg va, VaList vl, int idx) {
        try {
            if (va != null) return va.getIntArg(idx);
            if (vl != null) return vl.getIntArg(idx);
        } catch (Throwable ignored) {}
        return 0;
    }
    private static String hexPreview(byte[] b) {
        if (b == null) return "null";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(b.length, 16); i++) sb.append(String.format("%02x", b[i]));
        return sb.toString();
    }
    // -------- callObjectMethod --------
    @Override public DvmObject<?> callObjectMethod(BaseVM vm, DvmObject<?> o, String s, VarArg a) { return callInstance(vm, o, s, a, null); }
    @Override public DvmObject<?> callObjectMethodV(BaseVM vm, DvmObject<?> o, String s, VaList a) { return callInstance(vm, o, s, null, a); }
    @Override public DvmObject<?> callObjectMethod(BaseVM vm, DvmObject<?> o, DvmMethod m, VarArg a) { return callInstance(vm, o, m.getSignature(), a, null); }
    @Override public DvmObject<?> callObjectMethodV(BaseVM vm, DvmObject<?> o, DvmMethod m, VaList a) { return callInstance(vm, o, m.getSignature(), null, a); }




    private DvmObject<?> callInstance(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg va, VaList vl) {
        if (signature.startsWith("com/shopee/") || signature.startsWith("com/seasalt/") || signature.startsWith("com/garena/")) {
            return super.callObjectMethod(vm, dvmObject, signature, va);
        }
        if (signature.contains("toByteArray"))
            return new com.github.unidbg.linux.android.dvm.array.ByteArray(vm, new byte[]{(byte)0x30, (byte)0x82, (byte)0x01, (byte)0x23});
        if (signature.endsWith("getStackTrace()[Ljava/lang/StackTraceElement;"))
            return new ArrayObject(mockFrames(vm));
        if (signature.endsWith("String->toString()Ljava/lang/String;"))
            return dvmObject;
        if (signature.contains("SharedPreferences->edit"))
            return vm.resolveClass("android/content/SharedPreferences$Editor").newObject(dvmObject == null ? null : dvmObject.getValue());
        if (signature.contains("SharedPreferences$Editor->")) return dvmObject;
        if (signature.contains("MessageDigest->") || signature.contains("Mac->") || signature.contains("Cipher->")) {
            DvmObject<?> r = callJceInstance(vm, dvmObject, signature, va, vl);
            if (r != null || signature.contains("doFinal") || signature.contains("digest")) return r;
        }
        switch (signature) {
            case "android/app/ActivityThread->getApplication()Landroid/app/Application;":
                return vm.resolveClass("android/content/Context").newObject(null);
            case "android/content/Context->getApplicationContext()Landroid/content/Context;":
                return vm.resolveClass("android/content/Context").newObject(null);
            case "android/content/Context->getPackageManager()Landroid/content/pm/PackageManager;":
                return vm.resolveClass("android/content/pm/PackageManager").newObject(null);
            case "android/content/Context->getPackageName()Ljava/lang/String;":
                return new StringObject(vm, "com.shopee.lite.id");
            case "android/content/pm/PackageManager->getInstallerPackageName(Ljava/lang/String;)Ljava/lang/String;":
                return new StringObject(vm, "com.android.vending");
            case "android/provider/Settings$Secure->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;": {
                String key = argString(va, vl, 1);
                if ("android_id".equals(key)) {
                    String id = System.getenv("ANDROID_ID");
                    return new StringObject(vm, (id == null || id.isEmpty()) ? "f42963ccc6ef01dd" : id);
                }
                System.err.println("[SETTINGS] unhandled key=" + key);
                return new StringObject(vm, "");
            }
            case "android/content/Context->getContentResolver()Landroid/content/ContentResolver;":
                return vm.resolveClass("android/content/ContentResolver").newObject(null);
            case "android/content/pm/PackageManager->getPackageInfo(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;":
                return getPkgInfoObj();
            case "android/content/pm/ApplicationInfo->loadLabel(Landroid/content/pm/PackageManager;)Ljava/lang/CharSequence;":
                return new StringObject(vm, "Shopee");
            case "android/content/Context->getSharedPreferences(Ljava/lang/String;I)Landroid/content/SharedPreferences;":
            case "android/app/Application->getSharedPreferences(Ljava/lang/String;I)Landroid/content/SharedPreferences;": {
                String name = argString(va, vl, 0);
                return vm.resolveClass("android/content/SharedPreferences").newObject(name);
            }
            case "android/content/SharedPreferences->getString(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;": {
                String file = String.valueOf(dvmObject.getValue());
                String key = argString(va, vl, 0);
                String def = argString(va, vl, 1);
                Object v = PrefStore.get(file).get(key);
                if (System.getenv("PREFTRACE") != null) System.err.println("[PREF] getString " + file + "/" + key + " -> " + (v == null ? "MISS" : "hit:" + abbreviate(v)));
                return new StringObject(vm, v == null ? def : String.valueOf(v));
            }
            case "android/content/SharedPreferences->getStringSet(Ljava/lang/String;Ljava/util/Set;)Ljava/util/Set;": {
                String file = String.valueOf(dvmObject.getValue());
                String key = argString(va, vl, 0);
                Object v = PrefStore.get(file).get(key);
                return vm.resolveClass("java/util/HashSet").newObject(v);
            }
            default:
                System.err.println("[JNI-UNRESOLVED callInstance] sig=" + signature);
                return super.callObjectMethod(vm, dvmObject, signature, (VarArg) null);
        }
    }
    @Override public void callVoidMethod(BaseVM vm, DvmObject<?> o, String s, VarArg a) { callVoidInstance(vm, o, s, a, null); }
    @Override public void callVoidMethodV(BaseVM vm, DvmObject<?> o, String s, VaList a) { callVoidInstance(vm, o, s, null, a); }
    @Override public void callVoidMethod(BaseVM vm, DvmObject<?> o, DvmMethod m, VarArg a) { callVoidInstance(vm, o, m.getSignature(), a, null); }
    @Override public void callVoidMethodV(BaseVM vm, DvmObject<?> o, DvmMethod m, VaList a) { callVoidInstance(vm, o, m.getSignature(), null, a); }
    private void callVoidInstance(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg va, VaList vl) {
        try {
            Object engine = dvmObject == null ? null : dvmObject.getValue();
            if (signature.contains("MessageDigest->update") && engine instanceof java.security.MessageDigest) {
                byte[] b = rawBytes(va, vl);
                if (b != null) { ((java.security.MessageDigest) engine).update(b); System.err.println("[JCE] MD.update len=" + b.length); }
                return;
            }
            if (signature.contains("MessageDigest->digest")) return;
            if (signature.contains("Mac->update") && engine instanceof javax.crypto.Mac) {
                byte[] b = rawBytes(va, vl);
                if (b != null) ((javax.crypto.Mac) engine).update(b);
                return;
            }
            if (signature.contains("Cipher->update") && engine instanceof javax.crypto.Cipher) {
                byte[] b = rawBytes(va, vl);
                if (b != null) ((javax.crypto.Cipher) engine).update(b);
                return;
            }
        } catch (Throwable t) { System.err.println("[JCE-VOID-ERR] " + signature + ": " + t); return; }
        System.err.println("[JNI-UNRESOLVED callVoid] sig=" + signature);
        super.callVoidMethod(vm, dvmObject, signature, (VarArg) null);
    }

    public int callIntMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        return callIntInstance(vm, dvmObject, signature, varArg, null);
    }

    @Override
    public int callIntMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        return callIntInstance(vm, dvmObject, signature, null, vaList);
    }

    private int callIntInstance(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg va, VaList vl) {
        switch (signature) {
            case "android/content/SharedPreferences->getInt(Ljava/lang/String;I)I": {
                String file = String.valueOf(dvmObject.getValue());
                String key = argString(va, vl, 0);
                int def = argInt(va, vl, 1);
                Object v = PrefStore.get(file).get(key);
                if (System.getenv("PREFTRACE") != null) System.err.println("[PREF] getInt " + file + "/" + key + " -> " + (v == null ? "MISS" : v));
                return v == null ? def : ((Number) v).intValue();
            }
            default:
                System.err.println("[JNI-UNRESOLVED callInt] sig=" + signature);
                return super.callIntMethod(vm, dvmObject, signature, (VarArg) null);
        }
    }

    @Override
    public long callLongMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        return callLongInstance(vm, dvmObject, signature, varArg, null);
    }

    @Override
    public long callLongMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        return callLongInstance(vm, dvmObject, signature, null, vaList);
    }

    private long callLongInstance(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg va, VaList vl) {
        switch (signature) {
            case "android/content/SharedPreferences->getLong(Ljava/lang/String;J)J": {
                String file = String.valueOf(dvmObject.getValue());
                String key = argString(va, vl, 0);
                long def = argLong(va, vl, 1);
                Object v = PrefStore.get(file).get(key);
                if (System.getenv("PREFTRACE") != null) System.err.println("[PREF] getLong " + file + "/" + key + " -> " + (v == null ? "MISS" : v));
                return v == null ? def : ((Number) v).longValue();
            }
            default:
                System.err.println("[JNI-UNRESOLVED callLong] sig=" + signature);
                return super.callLongMethod(vm, dvmObject, signature, (VarArg) null);
        }
    }

    @Override
    public boolean callBooleanMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        return callBoolInstance(vm, dvmObject, signature, varArg, null);
    }

    @Override
    public boolean callBooleanMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        return callBoolInstance(vm, dvmObject, signature, null, vaList);
    }

    private boolean callBoolInstance(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg va, VaList vl) {
        if (signature.contains("Editor->commit")) return true;
        switch (signature) {
            case "android/content/SharedPreferences->getBoolean(Ljava/lang/String;Z)Z": {
                String file = String.valueOf(dvmObject.getValue());
                String key = argString(va, vl, 0);
                boolean def = argBool(va, vl, 1);
                Object v = PrefStore.get(file).get(key);
                if (System.getenv("PREFTRACE") != null) System.err.println("[PREF] getBool " + file + "/" + key + " -> " + (v == null ? "MISS" : v));
                return v == null ? def : (Boolean) v;
            }
            case "android/content/SharedPreferences->contains(Ljava/lang/String;)Z": {
                String file = String.valueOf(dvmObject.getValue());
                String key = argString(va, vl, 0);
                boolean hit = PrefStore.get(file).containsKey(key);
                if (System.getenv("PREFTRACE") != null) System.err.println("[PREF] contains " + file + "/" + key + " -> " + hit);
                return hit;
            }
            default:
                System.err.println("[JNI-UNRESOLVED callBool] sig=" + signature);
                return super.callBooleanMethod(vm, dvmObject, signature, (VarArg) null);
        }
    }

    private static final java.util.Map<String,String> BUILD_PROPS = buildProps();
    private static java.util.Map<String,String> buildProps() {
        java.util.Map<String,String> m = new java.util.HashMap<>();
        m.put("MANUFACTURER", "INFINIX");
        m.put("BRAND", "Infinix");
        m.put("MODEL", "Infinix X6873");
        m.put("DEVICE", "Infinix-X6873");
        m.put("PRODUCT", "tssi_64_64only_armv82_infinix");
        m.put("HARDWARE", "mt6765");
        m.put("BOARD", "tssi_64_64only_armv82_infinix");
        m.put("FINGERPRINT", "Infinix/X6873-OP/Infinix-X6873:15/AP3A.240905.015.A2/165010:user/release-keys");
        m.put("ID", "AP3A.240905.015.A2");
        m.put("DISPLAY", "X6873-15.1.2.165SP07(OP001PF001AZ)");
        m.put("TAGS", "release-keys");
        m.put("TYPE", "user");
        m.put("USER", "android");
        m.put("HOST", "android");
        m.put("TIME", "1650100000000");
        m.put("RADIO", "unknown");
        m.put("BOOTLOADER", "unknown");
        m.put("CPU_ABI", "arm64-v8a");
        m.put("CPU_ABI2", "");
        m.put("SERIAL", "unknown");
        m.put("VERSION.RELEASE", "15");
        m.put("VERSION.INCREMENTAL", "165010");
        m.put("VERSION.CODENAME", "REL");
        return m;
    }

    @Override
    public DvmObject<?> getStaticObjectField(BaseVM vm, DvmClass dvmClass, String signature) {
        if (signature.startsWith("android/os/Build->") || signature.startsWith("android/os/Build$VERSION->")) {
            int a = signature.indexOf("->") + 2, b = signature.indexOf(':');
            String field = (a > 1 && b > a) ? signature.substring(a, b) : signature;
            String v = BUILD_PROPS.get(field);
            if (v == null) System.err.println("[BUILD] unknown field " + field + " (using generic)");
            return new StringObject(vm, v != null ? v : "Infinix X6873");
        }
        System.err.println("[JNI-UNRESOLVED getStaticObjectField] sig=" + signature);
        return super.getStaticObjectField(vm, dvmClass, signature);
    }

    @Override
    public int getStaticIntField(BaseVM vm, DvmClass dvmClass, String signature) {
        if (signature.endsWith("SDK_INT:I")) return 35;
        if (signature.contains("wvvvuuwu:I")) return 486;
        if (signature.contains("wuvvuvvv:I")) return 2;
        if (signature.contains("wvvvvuuw:I")) return 11;
        System.err.println("[JNI-UNRESOLVED getStaticIntField] sig=" + signature);
        return super.getStaticIntField(vm, dvmClass, signature);
    }

    @Override
    public DvmObject<?> getObjectField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        if (dvmObject == getPkgInfoObj()) {
            if (signature.contains("versionName")) return new StringObject(vm, "2.93.61");
            if (signature.contains("applicationInfo")) return getAppInfoObj();
            if (signature.contains("signatures")) {
                DvmClass sigClass = vm.resolveClass("android/content/pm/Signature");
                return new ArrayObject(new DvmObject<?>[]{ sigClass.newObject(loadLiteCert()) });
            }
        }
        if (dvmObject == getAppInfoObj()) {
            if (signature.contains("sourceDir")) return new StringObject(vm, "/data/app/~~5pxTBIHMUOt8PxkNcz2H4A==/com.shopee.lite.id-_denlVao7hl-Wmh46rV3Iw==/base.apk");
        }
        System.err.println("[JNI-UNRESOLVED getObjectField] sig=" + signature);
        return super.getObjectField(vm, dvmObject, signature);
    }

    @Override
    public int getIntField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        if (dvmObject == getPkgInfoObj() && signature.contains("versionCode")) return 29361;
        if (dvmObject == getAppInfoObj() && signature.contains("flags")) return 29361;
        System.err.println("[JNI-UNRESOLVED getIntField] sig=" + signature);
        return super.getIntField(vm, dvmObject, signature);
    }

    @Override
    public long getLongField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        if (dvmObject == getPkgInfoObj() && (signature.contains("firstInstallTime") || signature.contains("lastUpdateTime"))) return 1727400000000L;
        System.err.println("[JNI-UNRESOLVED getLongField] sig=" + signature);
        return super.getLongField(vm, dvmObject, signature);
    }

    // ---- arg helpers (VarArg or VaList) ----
    private static String argString(VarArg va, VaList vl, int idx) {
        if (va != null) { DvmObject<?> o = va.getObjectArg(idx); return o == null ? null : String.valueOf(o.getValue()); }
        if (vl != null) { DvmObject<?> o = vl.getObjectArg(idx); return o == null ? null : String.valueOf(o.getValue()); }
        return null;
    }
    private static int argInt(VarArg va, VaList vl, int idx) {
        if (va != null) return va.getIntArg(idx);
        if (vl != null) return vl.getIntArg(idx);
        return 0;
    }
    private static long argLong(VarArg va, VaList vl, int idx) {
        if (va != null) return va.getLongArg(idx);
        if (vl != null) return vl.getLongArg(idx);
        return 0;
    }
    private static boolean argBool(VarArg va, VaList vl, int idx) {
        return argInt(va, vl, idx) != 0;
    }
}
