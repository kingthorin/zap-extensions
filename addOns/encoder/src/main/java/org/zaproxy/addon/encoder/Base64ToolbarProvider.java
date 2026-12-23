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

import static org.zaproxy.addon.encoder.processors.predefined.PredefinedSettings.KEY_BASE64_BREAK_LINES;
import static org.zaproxy.addon.encoder.processors.predefined.PredefinedSettings.KEY_BASE64_CHARSET;

import javax.swing.DefaultComboBoxModel;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JToolBar;
import org.parosproxy.paros.Constant;
import org.zaproxy.addon.encoder.processors.predefined.PredefinedSettings;

/** Toolbar for Base64 encode/decode panels (charset and break lines). */
class Base64ToolbarProvider implements OutputToolbarProvider {

    private static final String[] CHARSETS = {"ISO-8859-1", "US-ASCII", "UTF-8"};

    @Override
    public JToolBar createToolbar(OutputSettings settings, Runnable reprocess) {
        JToolBar toolbar = newToolbar();

        toolbar.add(new JLabel(Constant.messages.getString("encoder.toolbar.base64.charset")));
        DefaultComboBoxModel<String> model = new DefaultComboBoxModel<>(CHARSETS);
        String charset = PredefinedSettings.base64Charset(settings);
        if (model.getIndexOf(charset) == -1) {
            model.addElement(charset);
        }
        JComboBox<String> charsetCombo = new JComboBox<>(model);
        charsetCombo.setSelectedItem(charset);
        charsetCombo.addActionListener(
                e -> {
                    settings.set(KEY_BASE64_CHARSET, (String) charsetCombo.getSelectedItem());
                    reprocess.run();
                });
        toolbar.add(charsetCombo);

        toolbar.addSeparator();

        JCheckBox breakLinesCheck =
                new JCheckBox(Constant.messages.getString("encoder.toolbar.base64.breaklines"));
        breakLinesCheck.setSelected(PredefinedSettings.base64BreakLines(settings));
        breakLinesCheck.addActionListener(
                e -> {
                    settings.set(KEY_BASE64_BREAK_LINES, breakLinesCheck.isSelected());
                    reprocess.run();
                });
        toolbar.add(breakLinesCheck);
        return toolbar;
    }

    static JToolBar newToolbar() {
        JToolBar toolbar = new JToolBar();
        toolbar.setFloatable(false);
        toolbar.setRollover(true);
        return toolbar;
    }
}
