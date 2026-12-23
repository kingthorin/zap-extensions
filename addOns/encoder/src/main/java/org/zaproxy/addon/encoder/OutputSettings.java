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
package org.zaproxy.addon.encoder;

/**
 * Key/value settings private to one output panel, persisted by the Encoder add-on with that panel.
 *
 * <p>Keys and defaults are defined by whoever uses them (toolbar providers, processors); the
 * Encoder add-on stores them without interpreting them. Two panels never share settings, even when
 * they use the same processor.
 *
 * <p>Methods are safe to call from any thread.
 *
 * @since 1.10.0
 */
public interface OutputSettings {

    /**
     * Gets a setting.
     *
     * @param key the key of the setting.
     * @param defaultValue the value to return if the setting was not set.
     * @return the value, or {@code defaultValue}.
     */
    String getString(String key, String defaultValue);

    /**
     * Gets a boolean setting.
     *
     * @param key the key of the setting.
     * @param defaultValue the value to return if the setting was not set.
     * @return the value, or {@code defaultValue}.
     */
    boolean getBoolean(String key, boolean defaultValue);

    /**
     * Sets a setting. Persisted with the panel. Does not reprocess the output, callers should
     * request that themselves if needed.
     *
     * @param key the key of the setting.
     * @param value the value, {@code null} to remove the setting.
     */
    void set(String key, String value);

    /**
     * Sets a boolean setting.
     *
     * @param key the key of the setting.
     * @param value the value.
     * @see #set(String, String)
     */
    default void set(String key, boolean value) {
        set(key, String.valueOf(value));
    }
}
