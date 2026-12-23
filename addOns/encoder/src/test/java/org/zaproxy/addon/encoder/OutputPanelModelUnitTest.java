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

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.aMapWithSize;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Map;
import org.junit.jupiter.api.Test;

/** Unit test for {@link OutputPanelModel} and its {@link OutputSettings}. */
class OutputPanelModelUnitTest {

    @Test
    void shouldReturnDefaultsWhenSettingsNotSet() {
        // Given
        OutputSettings settings = new OutputPanelModel();
        // When / Then
        assertThat(settings.getString("any.key", "default"), is(equalTo("default")));
        assertThat(settings.getBoolean("any.flag", true), is(equalTo(true)));
    }

    @Test
    void shouldStoreArbitraryKeysWithoutKnowingTheirMeaning() {
        // Given
        OutputSettings settings = new OutputPanelModel();
        // When
        settings.set("third.party.key", "value");
        settings.set("third.party.flag", true);
        // Then
        assertThat(settings.getString("third.party.key", "default"), is(equalTo("value")));
        assertThat(settings.getBoolean("third.party.flag", false), is(equalTo(true)));
    }

    @Test
    void shouldRemoveSettingWhenSetToNull() {
        // Given
        OutputSettings settings = new OutputPanelModel();
        settings.set("key", "value");
        // When
        settings.set("key", (String) null);
        // Then
        assertThat(settings.getString("key", "default"), is(equalTo("default")));
    }

    @Test
    void shouldNotShareSettingsBetweenPanelsOfSameProcessor() {
        // Given
        OutputPanelModel one = new OutputPanelModel();
        OutputPanelModel two = new OutputPanelModel();
        one.setProcessorId("encoder.predefined.base64encode");
        two.setProcessorId("encoder.predefined.base64encode");
        // When
        one.set("base64.charset", "US-ASCII");
        // Then
        assertThat(two.getString("base64.charset", "UTF-8"), is(equalTo("UTF-8")));
    }

    @Test
    void shouldNotExposeInternalSettings() {
        // Given
        OutputPanelModel model = new OutputPanelModel();
        model.set("key", "value");
        // When
        Map<String, String> settings = model.getSettings();
        // Then
        assertThrows(UnsupportedOperationException.class, () -> settings.put("other", "value"));
        model.set("later", "value");
        assertThat(settings, is(aMapWithSize(1)));
    }

    @Test
    void shouldCopyIndependently() {
        // Given
        OutputPanelModel model = new OutputPanelModel();
        model.setName("name");
        model.setProcessorId("processor");
        model.set("key", "value");
        // When
        OutputPanelModel copy = model.copy();
        copy.set("key", "changed");
        // Then
        assertThat(copy.getName(), is(equalTo("name")));
        assertThat(copy.getProcessorId(), is(equalTo("processor")));
        assertThat(model.getString("key", ""), is(equalTo("value")));
    }
}
