// SPDX-License-Identifier: Apache-2.0
package ru.goprint.mobile;

import java.net.URI;
import java.util.Locale;

final class ServerAddress {
    final String origin;
    final String path;

    ServerAddress(String input, boolean qr) {
        String value = input.trim();
        if (!qr && !value.contains("://")) value = "https://" + value;
        URI uri = URI.create(value);
        int port = uri.getPort();
        if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null ||
                uri.getRawUserInfo() != null || port == 0 || port > 65535 ||
                uri.getRawAuthority().endsWith(":") || uri.getRawFragment() != null ||
                uri.getRawQuery() != null) {
            throw new IllegalArgumentException();
        }
        origin = "https://" + uri.getHost().toLowerCase(Locale.ROOT) +
                (port == -1 || port == 443 ? "" : ":" + port);
        String raw = uri.getRawPath();
        if (raw.matches("/device/[A-Za-z0-9-]{1,128}")) path = raw;
        else if (!qr && (raw.isEmpty() || raw.equals("/") || raw.equals("/login") || raw.equals("/print"))) path = "/";
        else throw new IllegalArgumentException();
    }

    boolean contains(String url) {
        return url != null && url.startsWith(origin + "/");
    }
}
