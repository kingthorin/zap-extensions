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

import javax.swing.JToolBar;

/**
 * Contributes a toolbar to output panels of given processors. Register it with {@link
 * OutputToolbarRegistry}.
 *
 * <p>The provider owns the meaning of its settings: it chooses the keys and defaults, reads them
 * from the {@link OutputSettings} of the panel, and decides when a change affects the output. The
 * Encoder add-on only stores the settings with the panel.
 *
 * <p>The interface is deliberately small (settings in, toolbar out, a callback to reprocess) so
 * that scripts can be adapted to it.
 *
 * @since 1.10.0
 */
@FunctionalInterface
public interface OutputToolbarProvider {

    /**
     * Creates a toolbar for one output panel. Called on the EDT, once per panel and again if the
     * set of registered providers changes, so it must not keep state outside the toolbar.
     *
     * @param settings the settings of that output panel only.
     * @param reprocess call after changing a setting that affects the output.
     * @return the toolbar, or {@code null} for none.
     */
    JToolBar createToolbar(OutputSettings settings, Runnable reprocess);
}
