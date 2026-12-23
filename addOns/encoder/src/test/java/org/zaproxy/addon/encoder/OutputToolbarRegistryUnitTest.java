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
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import javax.swing.JToolBar;
import org.junit.jupiter.api.Test;

/** Unit test for {@link OutputToolbarRegistry}. */
class OutputToolbarRegistryUnitTest {

    private static final String ID = "processor.id";

    private final OutputToolbarRegistry registry = new OutputToolbarRegistry();

    private static OutputToolbarProvider provider(String name) {
        return new OutputToolbarProvider() {
            @Override
            public JToolBar createToolbar(OutputSettings settings, Runnable reprocess) {
                JToolBar toolbar = new JToolBar();
                toolbar.setName(name);
                return toolbar;
            }

            @Override
            public String toString() {
                return name;
            }
        };
    }

    private List<JToolBar> create(String processorId) {
        return registry.createToolbars(processorId, new OutputPanelModel(), () -> {});
    }

    @Test
    void shouldHaveNoToolbarsWhenNoProviders() {
        assertThat(registry.getProviders(ID), is(empty()));
        assertThat(create(ID), is(empty()));
    }

    @Test
    void shouldRejectNullArguments() {
        assertThrows(NullPointerException.class, () -> registry.register(null, provider("a")));
        assertThrows(NullPointerException.class, () -> registry.register(ID, null));
    }

    @Test
    void shouldCreateToolbarsInRegistrationOrder() {
        // Given
        registry.register(ID, provider("first"));
        registry.register(ID, provider("second"));
        registry.register("other", provider("other"));
        // When
        List<JToolBar> toolbars = create(ID);
        // Then
        assertThat(toolbars, hasSize(2));
        assertThat(toolbars.get(0).getName(), is(equalTo("first")));
        assertThat(toolbars.get(1).getName(), is(equalTo("second")));
    }

    @Test
    void shouldIgnoreDuplicateRegistration() {
        // Given
        OutputToolbarProvider provider = provider("a");
        // When
        boolean first = registry.register(ID, provider);
        boolean second = registry.register(ID, provider);
        // Then
        assertThat(first, is(true));
        assertThat(second, is(false));
        assertThat(registry.getProviders(ID), hasSize(1));
    }

    @Test
    void shouldUnregisterFromProcessor() {
        // Given
        OutputToolbarProvider a = provider("a");
        OutputToolbarProvider b = provider("b");
        registry.register(ID, a);
        registry.register(ID, b);
        // When
        boolean removed = registry.unregister(ID, a);
        boolean removedAgain = registry.unregister(ID, a);
        // Then
        assertThat(removed, is(true));
        assertThat(removedAgain, is(false));
        assertThat(registry.getProviders(ID), contains(b));
    }

    @Test
    void shouldNotifyListenersOnlyWhenRegistrationsChange() {
        // Given
        AtomicInteger notifications = new AtomicInteger();
        registry.addChangeListener(notifications::incrementAndGet);
        OutputToolbarProvider a = provider("a");
        // When
        registry.register(ID, a);
        registry.register(ID, a);
        registry.unregister(ID, provider("unknown"));
        registry.unregister(ID, a);
        // Then
        assertThat(notifications.get(), is(equalTo(2)));
    }

    @Test
    void shouldNotNotifyRemovedListeners() {
        // Given
        AtomicInteger notifications = new AtomicInteger();
        Runnable listener = notifications::incrementAndGet;
        registry.addChangeListener(listener);
        registry.removeChangeListener(listener);
        // When
        registry.register(ID, provider("a"));
        // Then
        assertThat(notifications.get(), is(equalTo(0)));
    }

    @Test
    void shouldClearProviders() {
        // Given
        registry.register(ID, provider("a"));
        // When
        registry.clear();
        // Then
        assertThat(registry.getProviders(ID), is(empty()));
    }

    @Test
    void shouldSkipFailingAndEmptyProviders() {
        // Given
        registry.register(
                ID,
                (settings, reprocess) -> {
                    throw new IllegalStateException("broken");
                });
        registry.register(ID, (settings, reprocess) -> null);
        registry.register(ID, provider("works"));
        // When
        List<JToolBar> toolbars = create(ID);
        // Then
        assertThat(toolbars, hasSize(1));
        assertThat(toolbars.get(0).getName(), is(equalTo("works")));
    }

    @Test
    void shouldKeepNotifyingWhenListenerFails() {
        // Given
        AtomicInteger notifications = new AtomicInteger();
        registry.addChangeListener(
                () -> {
                    throw new IllegalStateException("broken");
                });
        registry.addChangeListener(notifications::incrementAndGet);
        // When
        registry.register(ID, provider("a"));
        // Then
        assertThat(notifications.get(), is(equalTo(1)));
    }

    @Test
    void shouldGiveProviderTheSettingsOfThePanelOnly() {
        // Given
        OutputPanelModel panel = new OutputPanelModel();
        OutputPanelModel other = new OutputPanelModel();
        registry.register(
                ID,
                (settings, reprocess) -> {
                    settings.set("key", "value");
                    reprocess.run();
                    return new JToolBar();
                });
        AtomicInteger reprocessed = new AtomicInteger();
        // When
        registry.createToolbars(ID, panel, reprocessed::incrementAndGet);
        // Then
        assertThat(panel.getString("key", ""), is(equalTo("value")));
        assertThat(other.getString("key", ""), is(equalTo("")));
        assertThat(reprocessed.get(), is(equalTo(1)));
    }
}
