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
package org.zaproxy.addon.encoder.processors.predefined;

import java.io.IOException;
import java.nio.charset.Charset;
import java.util.Base64;
import org.zaproxy.addon.encoder.OutputSettings;

public class Base64Decoder extends DefaultEncodeDecodeProcessor {

    private static final Base64Decoder INSTANCE = new Base64Decoder();

    @Override
    protected String processInternal(String value) throws IOException {
        return processInternal(value, null);
    }

    @Override
    protected String processInternal(String value, OutputSettings settings) throws IOException {
        Charset charset = Charset.forName(PredefinedSettings.base64Charset(settings));
        return new String(Base64.getMimeDecoder().decode(value), charset);
    }

    public static Base64Decoder getSingleton() {
        return INSTANCE;
    }
}
