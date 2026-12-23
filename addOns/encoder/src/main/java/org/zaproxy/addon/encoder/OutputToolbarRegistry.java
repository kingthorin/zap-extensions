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

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CopyOnWriteArrayList;
import javax.swing.JToolBar;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Registry of {@link OutputToolbarProvider}s by processor ID, available from {@link
 * ExtensionEncoder#getToolbarRegistry()}.
 *
 * <p>Add-ons that register providers must unregister them when unloaded, the registry otherwise
 * keeps them (and their classes) alive. Several providers can be registered for one processor, the
 * toolbars are shown in registration order. Registering the same provider again for the same
 * processor is ignored. Processors without providers have no toolbar.
 *
 * @since 1.10.0
 */
public class OutputToolbarRegistry {

    private static final Logger LOGGER = LogManager.getLogger(OutputToolbarRegistry.class);

    private final Map<String, List<OutputToolbarProvider>> providers = new LinkedHashMap<>();
    private final List<Runnable> listeners = new CopyOnWriteArrayList<>();

    /**
     * Registers a provider for the given processor.
     *
     * @return {@code true} if registered, {@code false} if it already was.
     */
    public boolean register(String processorId, OutputToolbarProvider provider) {
        Objects.requireNonNull(processorId);
        Objects.requireNonNull(provider);
        synchronized (providers) {
            List<OutputToolbarProvider> list =
                    providers.computeIfAbsent(processorId, k -> new ArrayList<>());
            if (list.contains(provider)) {
                return false;
            }
            list.add(provider);
        }
        notifyListeners();
        return true;
    }

    /**
     * Unregisters a provider from the given processor.
     *
     * @return {@code true} if it was registered.
     */
    public boolean unregister(String processorId, OutputToolbarProvider provider) {
        boolean removed;
        synchronized (providers) {
            List<OutputToolbarProvider> list = providers.get(processorId);
            removed = list != null && list.remove(provider);
            if (removed && list.isEmpty()) {
                providers.remove(processorId);
            }
        }
        if (removed) {
            notifyListeners();
        }
        return removed;
    }

    /** Removes all providers. */
    void clear() {
        synchronized (providers) {
            providers.clear();
        }
        notifyListeners();
    }

    /** Returns the providers registered for the processor, in registration order. */
    List<OutputToolbarProvider> getProviders(String processorId) {
        synchronized (providers) {
            List<OutputToolbarProvider> list = providers.get(processorId);
            return list == null ? List.of() : List.copyOf(list);
        }
    }

    /**
     * Creates the toolbars for an output panel. A provider that fails, or returns no toolbar, is
     * skipped.
     */
    List<JToolBar> createToolbars(String processorId, OutputSettings settings, Runnable reprocess) {
        List<JToolBar> toolbars = new ArrayList<>();
        for (OutputToolbarProvider provider : getProviders(processorId)) {
            try {
                JToolBar toolbar = provider.createToolbar(settings, reprocess);
                if (toolbar != null) {
                    toolbars.add(toolbar);
                }
            } catch (Exception | LinkageError e) {
                LOGGER.warn("Failed to create toolbar for {}", processorId, e);
            }
        }
        return toolbars;
    }

    /** Adds a listener, called whenever the registrations change. */
    void addChangeListener(Runnable listener) {
        listeners.add(listener);
    }

    void removeChangeListener(Runnable listener) {
        listeners.remove(listener);
    }

    private void notifyListeners() {
        for (Runnable listener : listeners) {
            try {
                listener.run();
            } catch (RuntimeException e) {
                LOGGER.warn("Failed to notify of toolbar changes.", e);
            }
        }
    }
}
