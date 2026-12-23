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
package org.zaproxy.addon.encoder.processors;

import org.zaproxy.addon.encoder.OutputSettings;

public interface EncodeDecodeProcessor {
    EncodeDecodeResult process(String value) throws Exception;

    /**
     * Processes the value with the settings of the output panel.
     *
     * <p>The default implementation ignores the settings and delegates to {@link #process(String)}.
     *
     * @param value the value to process.
     * @param settings the settings of the output panel, or {@code null} if there are none.
     * @return the result.
     * @throws Exception if an error occurred while processing.
     * @since 1.10.0
     */
    default EncodeDecodeResult process(String value, OutputSettings settings) throws Exception {
        return process(value);
    }
}
