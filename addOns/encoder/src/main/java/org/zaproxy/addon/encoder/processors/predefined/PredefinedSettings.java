/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.zaproxy.addon.encoder.processors.predefined;

import java.nio.charset.Charset;
import org.zaproxy.addon.encoder.OutputSettings;

/**
 * Keys, defaults, and typed reads of the per-output settings used by the predefined processors and
 * their toolbars. Defaults come from the legacy global options, so existing configurations keep
 * their behaviour until a panel overrides them. All methods accept {@code null} settings, meaning
 * "no per-output settings".
 *
 * @since 1.10.0
 */
public final class PredefinedSettings {

    public static final String KEY_BASE64_CHARSET = "base64.charset";
    public static final String KEY_BASE64_BREAK_LINES = "base64.breakLines";
    public static final String KEY_HASHERS_LOWERCASE = "hashers.lowercase";

    private PredefinedSettings() {}

    /** The charset to use, falling back to the default if unset or not supported. */
    public static String base64Charset(OutputSettings settings) {
        String defaultCharset = DefaultEncodeDecodeProcessor.getOptions().getBase64Charset();
        if (settings == null) {
            return defaultCharset;
        }
        String charset = settings.getString(KEY_BASE64_CHARSET, defaultCharset);
        try {
            return Charset.isSupported(charset) ? charset : defaultCharset;
        } catch (IllegalArgumentException e) {
            return defaultCharset;
        }
    }

    public static boolean base64BreakLines(OutputSettings settings) {
        boolean defaultValue = DefaultEncodeDecodeProcessor.getOptions().isBase64DoBreakLines();
        return settings == null
                ? defaultValue
                : settings.getBoolean(KEY_BASE64_BREAK_LINES, defaultValue);
    }

    public static boolean hashersLowerCase(OutputSettings settings) {
        boolean defaultValue = DefaultEncodeDecodeProcessor.getOptions().isHashersLowerCase();
        return settings == null
                ? defaultValue
                : settings.getBoolean(KEY_HASHERS_LOWERCASE, defaultValue);
    }
}
