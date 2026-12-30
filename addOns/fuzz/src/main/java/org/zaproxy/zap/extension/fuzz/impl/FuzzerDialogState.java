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
package org.zaproxy.zap.extension.fuzz.impl;

import java.util.List;
import org.zaproxy.zap.extension.fuzz.FuzzerMessageProcessor;
import org.zaproxy.zap.extension.fuzz.messagelocations.MessageLocationsReplacementStrategy;
import org.zaproxy.zap.extension.httppanel.Message;
import org.zaproxy.zap.model.MessageLocation;
import org.zaproxy.zap.view.messagelocation.MessageLocationHighlight;

/**
 * A snapshot of the user entered settings of a {@link FuzzerDialog}, used to restore them in a new
 * dialog.
 *
 * <p>It holds no Swing components, nor any reference to the dialog that it was captured from.
 *
 * @param <M> the type of the messages fuzzed.
 * @param <FMP> the type of the message processors.
 */
public final class FuzzerDialogState<M extends Message, FMP extends FuzzerMessageProcessor<M>> {

    /**
     * The settings of a message location.
     *
     * @param highlight the highlight of the location (colour), {@code null} if none.
     */
    public record LocationState(
            MessageLocation location,
            MessageLocationHighlight highlight,
            List<PayloadTableEntry> payloads,
            List<PayloadProcessorTableEntry> processors) {}

    /**
     * The raw values of the options widgets.
     *
     * @param handlerState the state of the handler specific options, {@code null} if none.
     */
    public record OptionsState(
            int threads,
            int retriesOnIOError,
            boolean maxErrorsEnabled,
            int maxErrors,
            int delayInMs,
            MessageLocationsReplacementStrategy strategy,
            Object handlerState) {}

    private final List<LocationState> locations;
    private final OptionsState options;
    private final List<FuzzerMessageProcessorTableEntry<M, FMP>> messageProcessors;

    /**
     * Constructs a {@code FuzzerDialogState} with the given state.
     *
     * @param messageProcessors the message processors, {@code null} if the dialog has none.
     */
    public FuzzerDialogState(
            List<LocationState> locations,
            OptionsState options,
            List<FuzzerMessageProcessorTableEntry<M, FMP>> messageProcessors) {
        this.locations = locations;
        this.options = options;
        this.messageProcessors = messageProcessors;
    }

    public List<LocationState> getLocations() {
        return locations;
    }

    public OptionsState getOptions() {
        return options;
    }

    public List<FuzzerMessageProcessorTableEntry<M, FMP>> getMessageProcessors() {
        return messageProcessors;
    }
}
