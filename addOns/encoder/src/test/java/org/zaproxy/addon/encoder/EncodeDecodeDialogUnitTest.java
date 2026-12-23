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
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.withSettings;

import java.awt.Component;
import java.awt.Container;
import java.awt.GraphicsEnvironment;
import java.util.ArrayList;
import java.util.List;
import javax.swing.JCheckBox;
import javax.swing.JToolBar;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.quality.Strictness;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.ExtensionLoader;
import org.parosproxy.paros.model.Model;
import org.zaproxy.addon.encoder.processors.EncodeDecodeProcessors;
import org.zaproxy.addon.encoder.processors.predefined.PredefinedSettings;
import org.zaproxy.zap.extension.script.ExtensionScript;
import org.zaproxy.zap.testutils.TestUtils;
import org.zaproxy.zap.utils.ZapTextArea;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** Unit test for the output panel lifecycle of {@link EncodeDecodeDialog}. */
class EncodeDecodeDialogUnitTest extends TestUtils {

    private static final String MD5 = EncodeDecodeProcessors.PREDEFINED_PREFIX + "md5hash";
    private static final String BASE64 = EncodeDecodeProcessors.PREDEFINED_PREFIX + "base64encode";
    private static final String UPPER = EncodeDecodeProcessors.PREDEFINED_PREFIX + "uppercase";

    private OutputToolbarRegistry registry;
    private EncodeDecodeDialog dialog;

    @BeforeEach
    void setUp() throws Exception {
        assumeFalse(GraphicsEnvironment.isHeadless(), "Requires a display.");
        setUpZap();
        mockMessages(new ExtensionEncoder());
        ExtensionLoader extensionLoader =
                mock(ExtensionLoader.class, withSettings().strictness(Strictness.LENIENT));
        ExtensionEncoder extEnc =
                mock(ExtensionEncoder.class, withSettings().strictness(Strictness.LENIENT));
        ExtensionScript extScript =
                mock(ExtensionScript.class, withSettings().strictness(Strictness.LENIENT));
        given(extensionLoader.getExtension(ExtensionEncoder.class)).willReturn(extEnc);
        given(extensionLoader.getExtension(ExtensionScript.class)).willReturn(extScript);
        given(extScript.getScripts(ExtensionEncoder.SCRIPT_TYPE_ENCODE_DECODE))
                .willReturn(List.of());
        Control.initSingletonForTesting(mock(Model.class), extensionLoader);
        EncodeDecodeOptions options = new EncodeDecodeOptions();
        options.load(new ZapXmlConfiguration());
        given(extEnc.getOptions()).willReturn(options);
        registry = new OutputToolbarRegistry();
        registry.register(MD5, new HashToolbarProvider());
        registry.register(BASE64, new Base64ToolbarProvider());
    }

    @AfterEach
    void tearDown() {
        if (dialog != null) {
            dialog.dispose();
        }
    }

    private static OutputPanelModel panel(String processorId) {
        OutputPanelModel panel = new OutputPanelModel();
        panel.setName("");
        panel.setProcessorId(processorId);
        return panel;
    }

    private void createDialog(OutputPanelModel... panels) {
        TabModel tab = new TabModel();
        tab.setName("tab");
        tab.getOutputPanels().addAll(List.of(panels));
        dialog = new EncodeDecodeDialog(new EncoderConfig.Data(List.of(tab), 0.5), registry);
        dialog.setInputField("admin");
    }

    private static <T extends Component> List<T> find(Container container, Class<T> type) {
        List<T> found = new ArrayList<>();
        for (Component child : container.getComponents()) {
            if (type.isInstance(child)) {
                found.add(type.cast(child));
            }
            if (child instanceof Container) {
                found.addAll(find((Container) child, type));
            }
        }
        return found;
    }

    private List<ZapTextArea> outputs() {
        List<ZapTextArea> outputs = new ArrayList<>();
        for (ZapTextArea area : find(dialog.getContentPane(), ZapTextArea.class)) {
            if (EncodeDecodeDialog.ENCODE_DECODE_RESULTFIELD.equals(area.getName())) {
                outputs.add(area);
            }
        }
        return outputs;
    }

    private List<JCheckBox> checkBoxes() {
        List<JCheckBox> boxes = new ArrayList<>();
        for (JToolBar toolbar : find(dialog.getContentPane(), JToolBar.class)) {
            boxes.addAll(find(toolbar, JCheckBox.class));
        }
        return boxes;
    }

    private List<OutputPanelModel> savedPanels() throws Exception {
        dialog.saveSetting();
        return EncoderConfig.loadConfig().getTabs().get(0).getOutputPanels();
    }

    @Test
    void shouldKeepSettingsIndependentForPanelsOfSameProcessor() throws Exception {
        // Given
        createDialog(panel(BASE64), panel(BASE64));
        List<JCheckBox> breakLines = checkBoxes();
        assertThat(breakLines, hasSize(2));
        // When
        breakLines.get(0).doClick();
        // Then
        List<OutputPanelModel> saved = savedPanels();
        assertThat(
                saved.get(0).getBoolean(PredefinedSettings.KEY_BASE64_BREAK_LINES, true),
                is(equalTo(false)));
        assertThat(
                saved.get(1).getString(PredefinedSettings.KEY_BASE64_BREAK_LINES, "not set"),
                is(equalTo("not set")));
        assertThat(breakLines.get(1).isSelected(), is(equalTo(true)));
    }

    @Test
    void shouldReprocessOnlyThePanelWhoseSettingChanged() {
        // Given a short input, so base64 has the same output with or without line breaks
        createDialog(panel(MD5), panel(MD5));
        String before = outputs().get(1).getText();
        // When
        checkBoxes().get(0).doClick();
        // Then
        assertThat(outputs().get(0).getText(), is(equalTo(before.toUpperCase())));
        assertThat(outputs().get(1).getText(), is(equalTo(before)));
    }

    @Test
    void shouldKeepToolbarsAndSettingsWithTheirPanelAfterDeletingAnother() throws Exception {
        // Given
        OutputPanelModel first = panel(MD5);
        OutputPanelModel second = panel(MD5);
        second.setName("second");
        OutputPanelModel third = panel(MD5);
        third.setName("third");
        createDialog(first, second, third);
        // When the first is deleted
        dialog.deleteOutputPanel(outputs().get(0));
        List<JCheckBox> boxes = checkBoxes();
        assertThat(boxes, hasSize(2));
        boxes.get(0).doClick();
        // Then the change is applied to the former second panel only
        List<OutputPanelModel> saved = savedPanels();
        assertThat(saved, hasSize(2));
        assertThat(saved.get(0).getName(), is(equalTo("second")));
        assertThat(
                saved.get(0).getBoolean(PredefinedSettings.KEY_HASHERS_LOWERCASE, true),
                is(equalTo(false)));
        assertThat(saved.get(1).getName(), is(equalTo("third")));
        assertThat(saved.get(1).getSettings().isEmpty(), is(equalTo(true)));
    }

    @Test
    void shouldAddPanelAfterDeletingOne() throws Exception {
        // Given
        createDialog(panel(MD5), panel(MD5));
        dialog.deleteOutputPanel(outputs().get(0));
        // When
        OutputPanelModel added = panel(MD5);
        added.setName("added");
        dialog.addOutputPanelToSelectedTab(added);
        // Then
        assertThat(outputs(), hasSize(2));
        assertThat(checkBoxes(), hasSize(2));
        checkBoxes().get(1).doClick();
        List<OutputPanelModel> saved = savedPanels();
        assertThat(saved.get(1).getName(), is(equalTo("added")));
        assertThat(saved.get(1).getSettings().isEmpty(), is(equalTo(false)));
        assertThat(saved.get(0).getSettings().isEmpty(), is(equalTo(true)));
    }

    @Test
    void shouldDeleteSelectedTabAndAddNewOnesAfterwards() throws Exception {
        // Given
        createDialog(panel(MD5));
        dialog.deleteSelectedTab();
        // When
        dialog.setTabs(List.of(tabWith(panel(MD5), panel(UPPER))));
        // Then
        assertThat(outputs(), hasSize(2));
        assertThat(checkBoxes(), hasSize(1));
        checkBoxes().get(0).doClick();
        assertThat(savedPanels().get(0).getSettings().isEmpty(), is(equalTo(false)));
    }

    private static TabModel tabWith(OutputPanelModel... panels) {
        TabModel tab = new TabModel();
        tab.setName("tab");
        tab.getOutputPanels().addAll(List.of(panels));
        return tab;
    }

    @Test
    void shouldHaveNoToolbarForProcessorWithoutProviders() {
        // Given / When
        createDialog(panel(UPPER));
        // Then
        assertThat(outputs(), hasSize(1));
        assertThat(find(dialog.getContentPane(), JCheckBox.class), hasSize(0));
    }

    @Test
    void shouldAddAndRemoveToolbarsWhenProvidersChange() throws Exception {
        // Given
        createDialog(panel(UPPER));
        OutputToolbarProvider provider = new HashToolbarProvider();
        // When
        registry.register(UPPER, provider);
        flushEdt();
        int withProvider = checkBoxes().size();
        registry.unregister(UPPER, provider);
        flushEdt();
        // Then
        assertThat(withProvider, is(equalTo(1)));
        assertThat(checkBoxes(), hasSize(0));
    }

    @Test
    void shouldNotBreakPanelWhenProviderFails() {
        // Given
        registry.register(
                UPPER,
                (settings, reprocess) -> {
                    throw new IllegalStateException("broken");
                });
        // When
        createDialog(panel(UPPER));
        // Then
        assertThat(outputs(), hasSize(1));
        assertThat(outputs().get(0).getText(), is(equalTo("ADMIN")));
    }

    @Test
    void shouldRestoreDefaultsOnReset() throws Exception {
        // Given
        createDialog(panel(MD5));
        checkBoxes().get(0).doClick();
        // When
        dialog.setTabs(EncoderConfig.loadDefaultConfig().getTabs());
        // Then
        assertThat(dialog.getContentPane().isVisible() && outputs().size() > 1, is(equalTo(true)));
        for (OutputPanelModel panel : savedPanels()) {
            assertThat(panel.getSettings().isEmpty(), is(equalTo(true)));
        }
    }

    private static void flushEdt() throws Exception {
        javax.swing.SwingUtilities.invokeAndWait(() -> {});
    }
}
