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
import static org.hamcrest.Matchers.is;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.testutils.TestUtils;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** Unit test for {@link EncoderConfig} (tabs and divider location). */
class EncoderConfigUnitTest extends TestUtils {

    private static final String CONFIG_PATH = "addOnData/encoder/config/encoder-config.xml";

    @BeforeEach
    void setUp() throws Exception {
        setUpZap();
    }

    @Test
    void shouldHaveDefaultDividerLocationWhenNoConfigFile() throws Exception {
        // Given no config file (loadConfig will use loadDefaultConfig)
        // When
        EncoderConfig.Data data = EncoderConfig.loadConfig();
        // Then
        assertThat(
                data.getDividerLocation(),
                is(equalTo(EncoderConfig.Data.DEFAULT_DIVIDER_LOCATION)));
    }

    @Test
    void noArgDataShouldUseDefaultConfigWhenAvailable() throws Exception {
        // Given default config is loadable (setUpZap provides ZAP home)
        // When
        EncoderConfig.Data fromLoad = EncoderConfig.loadDefaultConfig();
        EncoderConfig.Data fromNoArg = new EncoderConfig.Data();
        // Then
        assertThat(fromNoArg.getDividerLocation(), is(equalTo(fromLoad.getDividerLocation())));
        assertThat(fromNoArg.getTabs().size(), is(equalTo(fromLoad.getTabs().size())));
        for (int i = 0; i < fromLoad.getTabs().size(); i++) {
            assertThat(
                    fromNoArg.getTabs().get(i).getName(),
                    is(equalTo(fromLoad.getTabs().get(i).getName())));
        }
    }

    @Test
    void shouldSaveAndLoadDividerLocation() throws Exception {
        // Given
        List<TabModel> tabs = new ArrayList<>();
        double value = 0.35;
        // When
        EncoderConfig.saveConfig(new EncoderConfig.Data(tabs, value));
        // Then
        EncoderConfig.Data data = EncoderConfig.loadConfig();
        assertThat(data.getDividerLocation(), is(equalTo(value)));
    }

    @Test
    void shouldUseDefaultWhenDividerLocationInFileOutOfRange() throws Exception {
        // Given
        Path configFile = Paths.get(Constant.getZapHome(), CONFIG_PATH);
        Files.createDirectories(configFile.getParent());
        ZapXmlConfiguration config = new ZapXmlConfiguration();
        config.setProperty("dividerLocation", 1.5);
        config.save(configFile.toFile());
        // When
        EncoderConfig.Data data = EncoderConfig.loadConfig();
        // Then
        assertThat(
                data.getDividerLocation(),
                is(equalTo(EncoderConfig.Data.DEFAULT_DIVIDER_LOCATION)));
    }

    @Test
    void shouldSaveAndLoadSettingsPerOutputPanel() throws Exception {
        // Given two panels of the same processor with different settings
        OutputPanelModel one = panel("encoder.predefined.base64encode");
        one.set("base64.charset", "US-ASCII");
        one.set("base64.breakLines", false);
        OutputPanelModel two = panel("encoder.predefined.base64encode");
        two.set("base64.charset", "ISO-8859-1");
        OutputPanelModel three = panel("encoder.predefined.base64encode");
        EncoderConfig.saveConfig(new EncoderConfig.Data(List.of(tab(one, two, three)), 0.5));
        // When
        List<OutputPanelModel> loaded =
                EncoderConfig.loadConfig().getTabs().get(0).getOutputPanels();
        // Then
        assertThat(loaded.get(0).getString("base64.charset", ""), is(equalTo("US-ASCII")));
        assertThat(loaded.get(0).getBoolean("base64.breakLines", true), is(equalTo(false)));
        assertThat(loaded.get(1).getString("base64.charset", ""), is(equalTo("ISO-8859-1")));
        assertThat(loaded.get(1).getBoolean("base64.breakLines", true), is(equalTo(true)));
        assertThat(loaded.get(2).getSettings().isEmpty(), is(equalTo(true)));
    }

    @Test
    void shouldKeepSettingsWithLeadingDotsAndDelimitersWhenSavedAndLoaded() throws Exception {
        // Given
        OutputPanelModel panel = panel("processor");
        panel.set("a.b.c", "x,y;z");
        panel.set("with space", "<tag attr=\"v\">&</tag>");
        EncoderConfig.saveConfig(new EncoderConfig.Data(List.of(tab(panel)), 0.5));
        // When
        OutputPanelModel loaded =
                EncoderConfig.loadConfig().getTabs().get(0).getOutputPanels().get(0);
        // Then
        assertThat(loaded.getString("a.b.c", ""), is(equalTo("x,y;z")));
        assertThat(loaded.getString("with space", ""), is(equalTo("<tag attr=\"v\">&</tag>")));
    }

    @Test
    void shouldLoadLegacyConfigWithoutSettings() throws Exception {
        // Given
        Path configFile = Paths.get(Constant.getZapHome(), CONFIG_PATH);
        Files.createDirectories(configFile.getParent());
        Files.writeString(
                configFile,
                "<configuration><tabs><tab><name>t</name><outputpanels>"
                        + "<outputpanel><name/><processorId>p</processorId></outputpanel>"
                        + "<outputpanel><name>n</name><processorId>q</processorId></outputpanel>"
                        + "</outputpanels></tab></tabs><dividerLocation>0.3</dividerLocation>"
                        + "</configuration>");
        // When
        EncoderConfig.Data data = EncoderConfig.loadConfig();
        // Then
        List<OutputPanelModel> panels = data.getTabs().get(0).getOutputPanels();
        assertThat(panels.size(), is(equalTo(2)));
        assertThat(panels.get(0).getProcessorId(), is(equalTo("p")));
        assertThat(panels.get(1).getName(), is(equalTo("n")));
        assertThat(panels.get(0).getSettings().isEmpty(), is(equalTo(true)));
        assertThat(data.getDividerLocation(), is(equalTo(0.3)));
    }

    @Test
    void shouldNotExposeInternalTabsOrSettings() {
        // Given
        OutputPanelModel panel = panel("p");
        panel.set("key", "value");
        EncoderConfig.Data data = new EncoderConfig.Data(List.of(tab(panel)), 0.5);
        // When
        data.getTabs().get(0).getOutputPanels().get(0).set("key", "changed");
        data.getTabs().get(0).getOutputPanels().clear();
        panel.set("key", "changed too");
        // Then
        OutputPanelModel stored = data.getTabs().get(0).getOutputPanels().get(0);
        assertThat(stored.getString("key", ""), is(equalTo("value")));
    }

    @Test
    void shouldRestoreBundledDefaultsOnResetEvenIfDefaultsFileOnDiskIsStale() throws Exception {
        // Given
        Path stale =
                Paths.get(Constant.getZapHome(), "addOnData/encoder/config/encoder-default.xml");
        Files.createDirectories(stale.getParent());
        Files.writeString(stale, "<configuration/>");
        // When
        EncoderConfig.Data defaults = EncoderConfig.loadDefaultConfig();
        // Then
        assertThat(defaults.getTabs().isEmpty(), is(equalTo(false)));
        assertThat(
                defaults.getTabs().get(0).getOutputPanels().get(0).getSettings().isEmpty(),
                is(equalTo(true)));
    }

    @ParameterizedTest
    @ValueSource(strings = {"NaN", "Infinity", "-Infinity", "-1", "2", "not a number"})
    void shouldUseDefaultWhenDividerLocationInFileNotValid(String raw) throws Exception {
        // Given
        Path configFile = Paths.get(Constant.getZapHome(), CONFIG_PATH);
        Files.createDirectories(configFile.getParent());
        Files.writeString(
                configFile,
                "<configuration><dividerLocation>" + raw + "</dividerLocation></configuration>");
        // When
        EncoderConfig.Data data = EncoderConfig.loadConfig();
        // Then
        assertThat(
                data.getDividerLocation(),
                is(equalTo(EncoderConfig.Data.DEFAULT_DIVIDER_LOCATION)));
    }

    @ParameterizedTest
    @ValueSource(doubles = {Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY})
    void dataUsesDefaultWhenDividerLocationNotFinite(double raw) {
        EncoderConfig.Data data = new EncoderConfig.Data(List.of(), raw);
        assertThat(
                data.getDividerLocation(),
                is(equalTo(EncoderConfig.Data.DEFAULT_DIVIDER_LOCATION)));
    }

    private static OutputPanelModel panel(String processorId) {
        OutputPanelModel panel = new OutputPanelModel();
        panel.setName("");
        panel.setProcessorId(processorId);
        return panel;
    }

    private static TabModel tab(OutputPanelModel... panels) {
        TabModel tab = new TabModel();
        tab.setName("tab");
        tab.getOutputPanels().addAll(List.of(panels));
        return tab;
    }

    @ParameterizedTest
    @MethodSource("dataDividerLocationArgs")
    void dataUsesDefaultWhenDividerLocationOutOfRange(double raw, double expected) {
        // Given
        List<TabModel> tabs = List.of();
        // When
        EncoderConfig.Data data = new EncoderConfig.Data(tabs, raw);
        // Then
        assertThat(data.getDividerLocation(), is(equalTo(expected)));
    }

    static Stream<Arguments> dataDividerLocationArgs() {
        double d = EncoderConfig.Data.DEFAULT_DIVIDER_LOCATION;
        return Stream.of(
                Arguments.of(-0.1, d),
                Arguments.of(0.0, 0.0),
                Arguments.of(0.35, 0.35),
                Arguments.of(1.0, 1.0),
                Arguments.of(1.5, d));
    }
}
