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
package org.zaproxy.zap.extension.fuzz.httpfuzzer;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;

import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;

/** Unit test for {@link HttpFuzzerHandler#createDialogKey(HttpMessage)}. */
class HttpFuzzerHandlerDialogKeyUnitTest {

    @Test
    void shouldCreateSameKeyForSameMethodAndUri() throws Exception {
        // Given
        HttpMessage message1 = message("GET https://example.com/a?b=c HTTP/1.1");
        HttpMessage message2 = message("GET https://example.com/a?b=c HTTP/1.1");
        // When / Then
        assertThat(
                HttpFuzzerHandler.createDialogKey(message1),
                is(HttpFuzzerHandler.createDialogKey(message2)));
    }

    @Test
    void shouldCreateDifferentKeyForDifferentMethod() throws Exception {
        // Given
        HttpMessage get = message("GET https://example.com/a HTTP/1.1");
        HttpMessage post = message("POST https://example.com/a HTTP/1.1");
        // When / Then
        assertThat(
                HttpFuzzerHandler.createDialogKey(get),
                is(not(HttpFuzzerHandler.createDialogKey(post))));
    }

    @Test
    void shouldCreateDifferentKeyForDifferentQuery() throws Exception {
        // Given
        HttpMessage message1 = message("GET https://example.com/a?b=c HTTP/1.1");
        HttpMessage message2 = message("GET https://example.com/a?b=d HTTP/1.1");
        // When / Then
        assertThat(
                HttpFuzzerHandler.createDialogKey(message1),
                is(not(HttpFuzzerHandler.createDialogKey(message2))));
    }

    private static HttpMessage message(String requestLine) throws Exception {
        return new HttpMessage(new HttpRequestHeader(requestLine));
    }
}
