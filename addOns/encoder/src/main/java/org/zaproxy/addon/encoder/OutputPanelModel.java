/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2018 The ZAP Development Team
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

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * An output panel: its processor, name, and the {@link OutputSettings} it owns. Settings are
 * persisted inside the panel's own element, so they always stay with their panel.
 *
 * <p>Deliberately without {@code equals}/{@code hashCode}: panels are tracked by identity, so two
 * panels with the same name and processor remain distinct.
 */
public class OutputPanelModel implements OutputSettings {

    private String name;
    private String processorId;
    private final Map<String, String> settings = new LinkedHashMap<>();

    public String getProcessorId() {
        return processorId;
    }

    public void setProcessorId(String processorId) {
        this.processorId = processorId;
    }

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    @Override
    public synchronized String getString(String key, String defaultValue) {
        String value = settings.get(key);
        return value != null ? value : defaultValue;
    }

    @Override
    public synchronized boolean getBoolean(String key, boolean defaultValue) {
        String value = settings.get(key);
        return value != null ? Boolean.parseBoolean(value) : defaultValue;
    }

    @Override
    public synchronized void set(String key, String value) {
        if (value == null) {
            settings.remove(key);
        } else {
            settings.put(key, value);
        }
    }

    /** Returns a copy of the settings. */
    synchronized Map<String, String> getSettings() {
        return Collections.unmodifiableMap(new LinkedHashMap<>(settings));
    }

    synchronized void setSettings(Map<String, String> newSettings) {
        settings.clear();
        newSettings.forEach(this::set);
    }

    /** Returns an independent copy, with the same identity and settings. */
    OutputPanelModel copy() {
        OutputPanelModel copy = new OutputPanelModel();
        copy.name = name;
        copy.processorId = processorId;
        copy.setSettings(getSettings());
        return copy;
    }
}
