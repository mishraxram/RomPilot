// SPDX-License-Identifier: GPL-3.0-only
package dev.rompilot.scout;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.IntentFilter;
import android.net.Uri;
import android.os.BatteryManager;
import android.os.Build;
import android.os.Bundle;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Thin UI: collect facts on a background thread, hand them to Scan, show the answer. */
public final class MainActivity extends Activity {
    private TextView output;
    private Button guide;
    private String report = "";
    private boolean hindi = Locale.getDefault().getLanguage().equals("hi");
    private final List<Button> buttons = new ArrayList<>();
    private String guideUrl;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        int pad = Math.round(20 * getResources().getDisplayMetrics().density);
        column.setPadding(pad, pad, pad, pad);
        output = new TextView(this);
        output.setTextSize(17);
        output.setTextIsSelectable(true);
        column.addView(output);
        button(column, v -> scan());
        button(column, v -> getSystemService(ClipboardManager.class)
                .setPrimaryClip(ClipData.newPlainText("RomPilot scan", report)));
        button(column, v -> startActivity(Intent.createChooser(
                new Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, report), null)));
        button(column, v -> {
            hindi = !hindi;
            label();
            scan();
        });
        guide = button(column, v -> {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(guideUrl)));
            } catch (ActivityNotFoundException noBrowser) {
                output.append("\n\n" + guideUrl);
            }
        });
        ScrollView scroll = new ScrollView(this);
        scroll.setFitsSystemWindows(true);
        scroll.addView(column);
        setContentView(scroll);
        label();
        scan();
    }

    private void label() {
        String[] text = hindi
                ? new String[] {"दोबारा स्कैन करें", "रिपोर्ट कॉपी करें", "निजी जानकारी हटाकर रिपोर्ट साझा करें", "English",
                        "आधिकारिक गाइड खोलें"}
                : new String[] {"Scan again", "Copy report", "Share redacted report", "हिन्दी", "Open official guide"};
        for (int i = 0; i < text.length; i++) buttons.get(i).setText(text[i]);
    }

    private Button button(LinearLayout parent, View.OnClickListener action) {
        Button b = new Button(this);
        buttons.add(b);
        b.setOnClickListener(action);
        parent.addView(b);
        return b;
    }

    private void scan() {
        boolean hi = hindi;
        output.setText(hi ? "आपका फ़ोन स्कैन हो रहा है..." : "Scanning this phone...");
        guide.setVisibility(View.GONE);
        new Thread(() -> {
            String text;
            String shared;
            String url = null;
            try {
                // Public APIs first; getprop only adds what they cannot say and may be restricted.
                Map<String, String> p = new LinkedHashMap<>();
                p.put("ro.product.device", Build.DEVICE);
                p.put("ro.product.model", Build.MODEL);
                p.put("ro.product.manufacturer", Build.MANUFACTURER);
                p.put("ro.product.brand", Build.BRAND);
                p.put("ro.build.version.release", Build.VERSION.RELEASE);
                p.put("ro.build.version.security_patch", Build.VERSION.SECURITY_PATCH);
                if (Build.SUPPORTED_ABIS.length > 0) p.put("ro.product.cpu.abi", Build.SUPPORTED_ABIS[0]);
                try {
                    Scan.parseGetprop(String.join("\n", lines(getprop()))).forEach(p::putIfAbsent);
                } catch (Exception restricted) {
                    // Missing properties stay unknown.
                }
                List<String> tsv = lines(new InputStreamReader(getAssets().open("devices.tsv"), StandardCharsets.UTF_8));
                Scan.Result r = Scan.assess(p, attestedUnlocked(), battery(), Build.VERSION.SDK_INT, tsv);
                text = (hi ? hindiSummary(r.kind) + "\n\n" : "") + render(p, r);
                shared = text + "\n\n```json\n" + Scan.reportJson(p, r) + "\n```\n";
                if (r.match != null) url = "https://wiki.lineageos.org/devices/"
                        + r.match.slug.replace("_variant", "/variant") + "/";
            } catch (Exception e) {
                text = "Scan failed: " + e.getMessage() + "\nDo not flash anything based on this.";
                shared = text;
            }
            String shown = text;
            String copy = shared;
            String link = url;
            runOnUiThread(() -> {
                report = copy;
                guideUrl = link;
                output.setText(shown);
                guide.setVisibility(link == null ? View.GONE : View.VISIBLE);
            });
        }).start();
    }

    private static String render(Map<String, String> p, Scan.Result r) {
        StringBuilder s = new StringBuilder(r.headline).append("\n[").append(r.kind).append("]\n\n");
        s.append(p.get("ro.product.manufacturer")).append(' ').append(p.get("ro.product.model"))
                .append(" (").append(p.get("ro.product.device")).append("), Android ")
                .append(p.get("ro.build.version.release")).append('\n');
        for (String note : r.notes) s.append('\n').append(note);
        if (!r.todo.isEmpty()) {
            s.append("\n\nBefore you flash:");
            for (int i = 0; i < r.todo.size(); i++) s.append('\n').append(i + 1).append(". ").append(r.todo.get(i));
        }
        return s.append("\n\nSource: LineageOS wiki, CC BY-SA 3.0 (community data, not a verified recipe). "
                + "This app only reads. It cannot flash and has no internet access.").toString();
    }

    private static String hindiSummary(String kind) {
        switch (kind) {
            case "NeedsPrerequisite": return "इस फ़ोन के लिए LineageOS मौजूद है, पर पहले तैयारी ज़रूरी है।";
            case "UnlockBlocked": return "इस फ़ोन का बूटलोडर अनलॉक नहीं हो सकता। कुछ भी फ़्लैश न करें।";
            case "NoVerifiedRom": return "इस फ़ोन के लिए कोई भरोसेमंद ROM सूची में नहीं है। कुछ भी फ़्लैश न करें।";
            default: return "फ़ोन पहचाना नहीं जा सका। कुछ भी फ़्लैश न करें।";
        }
    }

    private static InputStreamReader getprop() throws Exception {
        return new InputStreamReader(new ProcessBuilder("/system/bin/getprop").start().getInputStream(),
                StandardCharsets.UTF_8);
    }

    private static List<String> lines(InputStreamReader in) throws Exception {
        try (BufferedReader reader = new BufferedReader(in)) {
            List<String> out = new ArrayList<>();
            for (String line = reader.readLine(); line != null; line = reader.readLine()) out.add(line);
            return out;
        }
    }

    private int battery() {
        Intent i = registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
        if (i == null) return -1;
        int level = i.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
        int scale = i.getIntExtra(BatteryManager.EXTRA_SCALE, -1);
        return level < 0 || scale <= 0 ? -1 : level * 100 / scale;
    }

    /** Creates a throwaway key and reads the bootloader state the secure hardware signs into it. */
    private static Boolean attestedUnlocked() {
        String alias = "scout-attest";
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
            generator.initialize(new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setAttestationChallenge(new byte[] {1})
                    .build());
            generator.generateKeyPair();
            KeyStore store = KeyStore.getInstance("AndroidKeyStore");
            store.load(null);
            byte[] ext = ((X509Certificate) store.getCertificate(alias)).getExtensionValue("1.3.6.1.4.1.11129.2.1.17");
            store.deleteEntry(alias);
            return ext == null ? null : Scan.attestedUnlocked(ext);
        } catch (Exception unavailable) {
            return null;
        }
    }
}
