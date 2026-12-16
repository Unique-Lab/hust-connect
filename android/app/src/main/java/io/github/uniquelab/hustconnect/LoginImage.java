// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package io.github.uniquelab.hustconnect;

import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Build;
import android.provider.MediaStore;

import java.io.IOException;
import java.io.OutputStream;
import java.util.UUID;

import static android.provider.MediaStore.MediaColumns.DISPLAY_NAME;
import static android.provider.MediaStore.MediaColumns.IS_PENDING;
import static android.provider.MediaStore.MediaColumns.MIME_TYPE;
import static android.provider.MediaStore.MediaColumns.RELATIVE_PATH;

// Called serially on the VPN service worker, including while the activity is hidden.
final class LoginImage {
    private final ContentResolver resolver;
    private final SharedPreferences pending;

    LoginImage(Context context) {
        resolver = context.getContentResolver();
        pending = context.getSharedPreferences("login-image", Context.MODE_PRIVATE);
    }

    boolean save(byte[] png) {
        if (Build.VERSION.SDK_INT < 29 || png == null || png.length == 0 || !clear()) return false;
        String name = "HUST-" + UUID.randomUUID() + ".png";
        ContentValues values = new ContentValues();
        values.put(DISPLAY_NAME, name);
        values.put(MIME_TYPE, "image/png");
        values.put(RELATIVE_PATH, "Pictures/HUST Connect");
        values.put(IS_PENDING, 1);
        try {
            Uri uri = resolver.insert(MediaStore.Images.Media.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY), values);
            if (uri == null) return false;
            // Record the disposable row before publishing it, so a later start can clean up.
            if (!pending.edit().putString("uri", uri.toString()).putString("name", name).commit()) {
                throw new IOException();
            }
            try (OutputStream out = resolver.openOutputStream(uri)) {
                if (out == null) throw new IOException();
                out.write(png);
            }
            values.clear();
            values.put(IS_PENDING, 0);
            if (resolver.update(uri, values, null, null) == 1) return true;
        } catch (IOException | RuntimeException ignored) {
            // Do not include provider errors or media URIs in connection logs.
        }
        clear();
        return false;
    }

    boolean clear() {
        String uri = pending.getString("uri", null);
        if (uri == null) return true;
        try {
            // A media ID can be reused after removal. Only delete our exact random name.
            resolver.delete(Uri.parse(uri), DISPLAY_NAME + " = ?", new String[]{pending.getString("name", "")});
            return pending.edit().clear().commit();
        } catch (RuntimeException ignored) {
            return false;
        }
    }
}
