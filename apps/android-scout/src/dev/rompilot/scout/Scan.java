// SPDX-License-Identifier: GPL-3.0-only
package dev.rompilot.scout;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Pure logic, no Android imports, so it is testable on a PC. */
public final class Scan {
    private Scan() {}

    /** Same read-only keys as crates/probe, minus serial numbers: they are never read. */
    static final List<String> PROPS = Arrays.asList(
            "ro.product.device", "ro.product.vendor.device", "ro.build.product", "ro.product.model",
            "ro.boot.hardware.sku", "ro.build.version.release", "ro.build.version.security_patch",
            "ro.build.version.oneui", "ro.boot.flash.locked", "ro.build.ab_update",
            "ro.product.manufacturer", "ro.product.brand", "ro.product.cpu.abi",
            "ro.boot.verifiedbootstate", "ro.boot.dynamic_partitions", "ro.treble.enabled",
            "ro.oem_unlock_supported", "sys.oem_unlock_allowed");

    /** Parses `getprop` output ("[key]: [value]"), keeping allowlisted non-empty values only. */
    public static Map<String, String> parseGetprop(String dump) {
        Map<String, String> out = new LinkedHashMap<>();
        for (String line : dump.split("\n")) {
            int sep = line.indexOf("]: [");
            if (!line.startsWith("[") || sep < 0 || !line.endsWith("]")) continue;
            String key = line.substring(1, sep);
            String value = line.substring(sep + 4, line.length() - 1).trim();
            if (PROPS.contains(key) && !value.isEmpty()) out.put(key, value);
        }
        return out;
    }

    /**
     * Bootloader state from the Android key attestation extension (OID 1.3.6.1.4.1.11129.2.1.17).
     * Returns TRUE = unlocked, FALSE = locked, null = no hardware-backed answer.
     * The certificate chain is not verified, so a rooted phone could fake this.
     */
    public static Boolean attestedUnlocked(byte[] extensionValue) {
        try {
            Der outer = Der.read(extensionValue, 0, extensionValue.length); // OCTET STRING wrapper
            List<Der> desc = Der.read(extensionValue, outer.start, outer.end).children(extensionValue);
            int level = extensionValue[desc.get(1).start];
            if (level < 1) return null; // software attestation proves nothing
            for (Der entry : desc.get(7).children(extensionValue)) {
                if (entry.tag != 704) continue; // [704] rootOfTrust
                List<Der> rot = entry.children(extensionValue).get(0).children(extensionValue);
                return extensionValue[rot.get(1).start] == 0;
            }
            return null;
        } catch (RuntimeException malformed) {
            return null;
        }
    }

    private static final class Der {
        final int tag, start, end;

        private Der(int tag, int start, int end) {
            this.tag = tag;
            this.start = start;
            this.end = end;
        }

        static Der read(byte[] b, int at, int limit) {
            int tag = b[at++] & 0x1f;
            if (tag == 0x1f) {
                tag = 0;
                int next;
                do {
                    next = b[at++] & 0xff;
                    tag = (tag << 7) | (next & 0x7f);
                } while ((next & 0x80) != 0);
            }
            int length = b[at++] & 0xff;
            if (length > 0x7f) {
                int count = length & 0x7f;
                if (count < 1 || count > 3) throw new IllegalArgumentException("bad length");
                length = 0;
                while (count-- > 0) length = (length << 8) | (b[at++] & 0xff);
            }
            if (at + length > limit) throw new IllegalArgumentException("truncated");
            return new Der(tag, at, at + length);
        }

        List<Der> children(byte[] b) {
            List<Der> out = new ArrayList<>();
            for (int at = start; at < end; at = out.get(out.size() - 1).end) out.add(read(b, at, end));
            return out;
        }
    }

    /** One line of assets/devices.tsv. */
    public static final class Device {
        final String slug, name, codename, version;
        final List<String> models;
        final boolean maintained;

        Device(String line) {
            String[] f = line.split("\t", -1);
            slug = f[0];
            name = f[1];
            codename = f[2];
            models = Arrays.asList(f[3].split("\\|"));
            maintained = f[4].equals("1");
            version = f[5];
        }

        boolean hasModel(String model) {
            for (String m : models) if (m.equalsIgnoreCase(model)) return true;
            return false;
        }
    }

    /** Verdict kind names follow crates/verdict. There is no "Supported": no signed recipe exists. */
    public static final class Result {
        public String kind, headline;
        public Device match;
        public Boolean unlocked;
        public Integer battery;
        public final List<String> todo = new ArrayList<>();
        public final List<String> notes = new ArrayList<>();

        Result set(String kind, String headline) {
            this.kind = kind;
            this.headline = headline;
            return this;
        }
    }

    public static Result assess(Map<String, String> p, Boolean attested, int battery, int sdk, List<String> tsv) {
        Result r = new Result();
        String model = p.getOrDefault("ro.product.model", "");
        String locked = p.get("ro.boot.flash.locked");
        Boolean reported = "0".equals(locked) ? Boolean.TRUE : "1".equals(locked) ? Boolean.FALSE : null;
        Boolean unlocked = attested != null ? attested : reported;
        if (attested != null && reported != null && !attested.equals(reported)) {
            unlocked = null;
            r.notes.add("Hardware and system disagree about the bootloader. Treat it as unknown.");
        }
        r.unlocked = unlocked;
        r.battery = battery < 0 || battery > 100 ? null : battery;
        r.notes.add("Bootloader: " + (unlocked == null ? "could not be read" : unlocked ? "unlocked" : "locked")
                + (attested != null && unlocked != null ? " (hardware attestation, chain not verified)" : ""));
        r.notes.add("Battery: " + (battery < 0 ? "unknown" : battery + "%"));
        r.notes.add("Project Treble: " + yesNo(p.get("ro.treble.enabled"))
                + ", A/B slots: " + yesNo(p.get("ro.build.ab_update"))
                + ", dynamic partitions: " + yesNo(p.get("ro.boot.dynamic_partitions")));

        List<String> codenames = new ArrayList<>();
        for (String key : new String[] {"ro.product.device", "ro.product.vendor.device", "ro.build.product"}) {
            String v = p.get(key);
            if (v != null && !codenames.contains(v)) codenames.add(v);
        }
        if (codenames.isEmpty() || model.isEmpty()) {
            return r.set("UnknownDevice", "Could not identify this phone. Do not flash anything.");
        }

        Device exact = null, codeOnly = null;
        for (String line : tsv) {
            Device d = new Device(line);
            if (!codenames.contains(d.codename)) continue;
            if (d.hasModel(model)) {
                if (exact == null || d.maintained) exact = d;
            } else if (codeOnly == null) {
                codeOnly = d;
            }
        }
        r.match = exact != null ? exact : codeOnly;

        String blocked = brandBlock(p, sdk);
        if (blocked != null && !Boolean.TRUE.equals(unlocked)) return r.set("UnlockBlocked", blocked);
        if (p.getOrDefault("ro.product.manufacturer", "").equalsIgnoreCase("xiaomi")) {
            r.notes.add("Xiaomi requires account approval and a waiting period before unlocking.");
        }

        if (r.match == null) {
            if ("true".equals(p.get("ro.treble.enabled"))) {
                r.notes.add("Treble phones can sometimes boot a generic system image (GSI). That is unofficial and riskier.");
            }
            return r.set("NoVerifiedRom", "No official LineageOS build is listed for this phone.");
        }
        if (exact == null) {
            return r.set("NoVerifiedRom", "Codename matches " + r.match.name + ", but your model " + model
                    + " is not listed. Do not flash it.");
        }
        if (!r.match.maintained) {
            return r.set("NoVerifiedRom", r.match.name + " is listed but no longer maintained (last LineageOS "
                    + r.match.version + ").");
        }
        if (!Boolean.TRUE.equals(unlocked)) r.todo.add("Unlock the bootloader. This erases the phone.");
        r.todo.add("Back up photos, chats and 2FA codes.");
        if (battery < 60) r.todo.add("Charge to at least 60%.");
        r.todo.add("Download the stock firmware for " + model + " so you can go back.");
        r.todo.add("Read the whole official guide, then flash from a PC over USB.");
        return r.set("NeedsPrerequisite", r.match.name + " has LineageOS " + r.match.version + ". Prepare first.");
    }

    /** JSON that crates/probe's ScoutReport can deserialize. Only allowlisted properties go in. */
    public static String reportJson(Map<String, String> p, Result r) {
        Map<String, Object> profile = new LinkedHashMap<>();
        profile.put("codename", p.getOrDefault("ro.product.device", "unknown"));
        profile.put("model", p.getOrDefault("ro.product.model", "unknown"));
        profile.put("sku", p.get("ro.boot.hardware.sku"));
        profile.put("android_version", p.get("ro.build.version.release"));
        profile.put("security_patch", p.get("ro.build.version.security_patch"));
        profile.put("bootloader_unlocked", r.unlocked);
        profile.put("battery_percent", r.battery);
        String ab = p.get("ro.build.ab_update");
        profile.put("ab_slots", "true".equals(ab) ? Boolean.TRUE : "false".equals(ab) ? Boolean.FALSE : null);
        profile.put("anti_rollback_index", null);
        profile.put("transport_mode", "Unknown"); // scanned on the phone itself, no adb
        Map<String, String> allowed = new LinkedHashMap<>(p);
        allowed.keySet().retainAll(PROPS);
        profile.put("properties", allowed);

        List<Object> evidence = new ArrayList<>();
        if (r.match != null) {
            Map<String, String> item = new LinkedHashMap<>();
            item.put("source", "lineageos-wiki");
            item.put("key", "listed_device");
            item.put("value", r.match.slug);
            evidence.add(item);
        }

        Map<String, Object> report = new LinkedHashMap<>();
        report.put("schema_version", "rompilot.scout.v1");
        report.put("generated_by", "RomPilot Android Scout 0.1");
        report.put("hardware_verified", false);
        report.put("read_only_verified", true);
        report.put("commands_executed", 1);
        report.put("pairing_method", null);
        report.put("target_display", "this phone (on-device scan)");
        report.put("profile", profile);
        report.put("warnings", r.notes);
        report.put("redacted", true);
        report.put("verdict_kind", r.kind);
        report.put("verdict_reason", r.headline);
        report.put("evidence", evidence);
        StringBuilder out = new StringBuilder();
        json(out, report);
        return out.toString();
    }

    private static void json(StringBuilder out, Object v) {
        if (v instanceof Map) {
            out.append('{');
            String comma = "";
            for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                out.append(comma);
                json(out, e.getKey());
                out.append(':');
                json(out, e.getValue());
                comma = ",";
            }
            out.append('}');
        } else if (v instanceof List) {
            out.append('[');
            String comma = "";
            for (Object item : (List<?>) v) {
                out.append(comma);
                json(out, item);
                comma = ",";
            }
            out.append(']');
        } else if (v instanceof String) {
            out.append('"');
            for (char c : ((String) v).toCharArray()) {
                if (c == '"' || c == '\\') out.append('\\').append(c);
                else if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
                else out.append(c);
            }
            out.append('"');
        } else {
            out.append(v); // Boolean, Integer or null
        }
    }

    private static String brandBlock(Map<String, String> p, int sdk) {
        String maker = p.getOrDefault("ro.product.manufacturer", "").toLowerCase(java.util.Locale.ROOT);
        if (maker.equals("samsung")) {
            String oneUi = p.getOrDefault("ro.build.version.oneui", "");
            boolean eight = oneUi.matches("\\d{1,9}") ? Integer.parseInt(oneUi) >= 80000 : sdk >= 36;
            return eight ? "Samsung is reported to have removed bootloader unlocking in One UI 8." : null;
        }
        if (Arrays.asList("huawei", "honor", "vivo", "asus").contains(maker)) {
            return "No public bootloader unlock is known for " + maker + " phones now.";
        }
        return null;
    }

    private static String yesNo(String v) {
        return "true".equals(v) ? "yes" : "false".equals(v) ? "no" : "unknown";
    }
}
