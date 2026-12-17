// SPDX-License-Identifier: GPL-3.0-only
package dev.rompilot.scout;

import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;

/** Run with test.sh. Plain asserts, no test framework. */
public final class ScanTest {
    public static void main(String[] args) throws Exception {
        Map<String, String> p = Scan.parseGetprop("[ro.product.device]: [beryllium]\n[ro.serialno]: [SECRET]\n"
                + "[ro.product.model]: [POCO F1]\n[ro.product.manufacturer]: [Xiaomi]\n[ro.boot.flash.locked]: []\n");
        assert p.size() == 3 : p;
        assert !p.containsValue("SECRET");

        assert Boolean.TRUE.equals(Scan.attestedUnlocked(attestation(1, false)));
        assert Boolean.FALSE.equals(Scan.attestedUnlocked(attestation(2, true)));
        assert Scan.attestedUnlocked(attestation(0, false)) == null : "software attestation must not count";
        assert Scan.attestedUnlocked(new byte[] {4, 50, 48}) == null : "truncated input";

        List<String> tsv = Files.readAllLines(Paths.get(args[0]));
        assert tsv.size() > 700 : tsv.size();
        Scan.Device sample = null;
        for (String line : tsv) {
            Scan.Device d = new Scan.Device(line);
            if (d.maintained && !d.models.get(0).isEmpty()) {
                sample = d;
                break;
            }
        }
        p.put("ro.product.device", sample.codename);
        p.put("ro.product.model", sample.models.get(0));
        Scan.Result r = Scan.assess(p, null, 40, 33, tsv);
        assert r.kind.equals("NeedsPrerequisite") : r.headline;
        assert r.todo.size() == 5 : r.todo;

        p.put("ro.product.model", "NOT-A-MODEL");
        assert Scan.assess(p, null, 80, 33, tsv).kind.equals("NoVerifiedRom");

        p.put("ro.product.device", "no-such-codename");
        assert Scan.assess(p, null, 80, 33, tsv).match == null;

        p.put("ro.product.manufacturer", "samsung");
        assert Scan.assess(p, Boolean.FALSE, 80, 36, tsv).kind.equals("UnlockBlocked");
        assert Scan.assess(p, Boolean.TRUE, 80, 36, tsv).kind.equals("NoVerifiedRom");

        // Report format shared with crates/probe (fixture is parsed by its Rust test).
        Map<String, String> q = Scan.parseGetprop("[ro.product.device]: [beryllium]\n[ro.product.model]: [POCO F1]\n"
                + "[ro.product.manufacturer]: [Xiaomi]\n[ro.build.ab_update]: [false]\n[ro.serialno]: [SECRET]\n");
        q.put("ro.serialno", "SECRET");
        q.put("ro.build.version.release", "quote \" slash \\ tab \t");
        String json = Scan.reportJson(q, Scan.assess(q, null, -1, 33, tsv));
        assert !json.contains("SECRET") && !json.contains("serialno") : json;
        assert !json.contains("\"Supported\"") : json;
        assert json.contains("\"battery_percent\":null") : json;
        java.nio.file.Path fixture = Paths.get(args[1]);
        if (System.getenv("UPDATE_FIXTURE") != null) Files.write(fixture, (json + "\n").getBytes("UTF-8"));
        assert new String(Files.readAllBytes(fixture), "UTF-8").equals(json + "\n") : "stale fixture: " + json;

        p.remove("ro.product.device");
        assert Scan.assess(p, null, 80, 33, tsv).kind.equals("UnknownDevice");
        System.out.println("ScanTest OK, " + tsv.size() + " devices");
    }

    /** Minimal KeyDescription wrapped in an OCTET STRING, as getExtensionValue returns it. */
    private static byte[] attestation(int level, boolean locked) {
        byte[] rot = tlv(new int[] {0x30}, tlv(new int[] {4}, new byte[32]),
                tlv(new int[] {1}, new byte[] {(byte) (locked ? 0xff : 0)}), tlv(new int[] {10}, new byte[] {0}));
        byte[] none = tlv(new int[] {0x30});
        byte[] tee = tlv(new int[] {0x30}, tlv(new int[] {0xbf, 0x85, 0x40}, rot));
        byte[] version = tlv(new int[] {2}, new byte[] {100});
        byte[] security = tlv(new int[] {10}, new byte[] {(byte) level});
        return tlv(new int[] {4}, tlv(new int[] {0x30}, version, security, version, security,
                tlv(new int[] {4}, new byte[1]), tlv(new int[] {4}), none, tee));
    }

    private static byte[] tlv(int[] tag, byte[]... parts) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        for (byte[] part : parts) body.write(part, 0, part.length);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int t : tag) out.write(t);
        if (body.size() > 127) out.write(0x81);
        out.write(body.size());
        out.write(body.toByteArray(), 0, body.size());
        return out.toByteArray();
    }
}
