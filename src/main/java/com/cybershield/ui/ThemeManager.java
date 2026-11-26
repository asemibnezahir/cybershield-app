package com.cybershield.ui;

import com.cybershield.enums.Severity;
import java.awt.AlphaComposite;
import java.awt.BasicStroke;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.GradientPaint;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridBagConstraints;
import java.awt.Insets;
import java.awt.LayoutManager;
import java.awt.Polygon;
import java.awt.RadialGradientPaint;
import java.awt.Rectangle;
import java.awt.RenderingHints;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;
import java.awt.geom.Point2D;
import java.awt.geom.RoundRectangle2D;
import javax.swing.BorderFactory;
import javax.swing.DefaultListCellRenderer;
import javax.swing.Icon;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollBar;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingConstants;
import javax.swing.UIManager;
import javax.swing.border.Border;
import javax.swing.plaf.basic.BasicButtonUI;
import javax.swing.plaf.basic.BasicScrollBarUI;
import javax.swing.plaf.basic.BasicTabbedPaneUI;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.JTableHeader;

/**
 * Centralized CyberShield Black & Dark Green Glassmorphism theme system, vector iconography,
 * glass panel primitives, and reusable Swing styling utilities.
 */
public final class ThemeManager {

    // Core Black & Dark Forest Green Glassmorphism Palette
    public static final Color BACKGROUND = Color.decode("#050807");
    public static final Color SIDEBAR = Color.decode("#090F0C");
    public static final Color CARD = Color.decode("#101B15");
    public static final Color GLASS_SURFACE = Color.decode("#14231B");
    public static final Color PRIMARY_GREEN = Color.decode("#00E676");
    public static final Color SECONDARY_GREEN = Color.decode("#00C853");
    public static final Color BORDER = Color.decode("#1E4932");
    public static final Color TEXT_PRIMARY = Color.decode("#E8F5E9");
    public static final Color TEXT_SECONDARY = Color.decode("#8FAF98");
    public static final Color DANGER = Color.decode("#FF5252");
    public static final Color WARNING = Color.decode("#FFC107");

    // Supporting Surface & Semantic Tones
    public static final Color INPUT_BG = Color.decode("#070D0A");
    public static final Color HEADER_BG = Color.decode("#070C0A");
    public static final Color TABLE_BG = Color.decode("#0A130E");
    public static final Color TABLE_ALT_ROW = Color.decode("#0D1812");
    public static final Color TABLE_HEADER_BG = Color.decode("#0D2318");
    public static final Color TABLE_SELECTION_BG = Color.decode("#163826");
    public static final Color PRIMARY_TEXT_DARK = Color.decode("#04140B");
    public static final Color HIGH_ORANGE = new Color(255, 138, 76);

    // Typography Hierarchy
    public static final Font FONT_BRAND = new Font("Segoe UI", Font.BOLD, 19);
    public static final Font FONT_TITLE = new Font("Segoe UI", Font.BOLD, 24);
    public static final Font FONT_HEADER = new Font("Segoe UI", Font.BOLD, 15);
    public static final Font FONT_BODY = new Font("Segoe UI", Font.PLAIN, 13);
    public static final Font FONT_BOLD = new Font("Segoe UI", Font.BOLD, 13);
    public static final Font FONT_SMALL = new Font("Segoe UI", Font.PLAIN, 12);
    public static final Font FONT_BADGE = new Font("Segoe UI", Font.BOLD, 11);
    public static final Font FONT_KPI = new Font("Segoe UI", Font.BOLD, 30);

    public enum ButtonVariant {
        PRIMARY,
        SECONDARY,
        DANGER,
        GHOST
    }

    private ThemeManager() {
    }

    /**
     * Installs global Swing UIManager defaults so frames, inputs, tables, tabs, and OptionPanes
     * share a unified black & dark green SOC theme.
     */
    public static void applyGlobalTheme() {
        UIManager.put("Panel.background", BACKGROUND);
        UIManager.put("Panel.foreground", TEXT_PRIMARY);
        UIManager.put("OptionPane.background", CARD);
        UIManager.put("OptionPane.messageForeground", TEXT_PRIMARY);
        UIManager.put("OptionPane.messageFont", FONT_BODY);
        UIManager.put("OptionPane.buttonFont", FONT_BOLD);
        UIManager.put("Button.background", GLASS_SURFACE);
        UIManager.put("Button.foreground", TEXT_PRIMARY);
        UIManager.put("Button.select", TABLE_SELECTION_BG);
        UIManager.put("Button.focus", PRIMARY_GREEN);
        UIManager.put("Label.foreground", TEXT_PRIMARY);
        UIManager.put("TextField.background", INPUT_BG);
        UIManager.put("TextField.foreground", TEXT_PRIMARY);
        UIManager.put("TextField.caretForeground", PRIMARY_GREEN);
        UIManager.put("PasswordField.background", INPUT_BG);
        UIManager.put("PasswordField.foreground", TEXT_PRIMARY);
        UIManager.put("PasswordField.caretForeground", PRIMARY_GREEN);
        UIManager.put("TextArea.background", INPUT_BG);
        UIManager.put("TextArea.foreground", TEXT_PRIMARY);
        UIManager.put("TextArea.caretForeground", PRIMARY_GREEN);
        UIManager.put("ComboBox.background", INPUT_BG);
        UIManager.put("ComboBox.foreground", TEXT_PRIMARY);
        UIManager.put("ComboBox.selectionBackground", TABLE_SELECTION_BG);
        UIManager.put("ComboBox.selectionForeground", PRIMARY_GREEN);
        UIManager.put("Table.background", TABLE_BG);
        UIManager.put("Table.foreground", TEXT_PRIMARY);
        UIManager.put("Table.selectionBackground", TABLE_SELECTION_BG);
        UIManager.put("Table.selectionForeground", TEXT_PRIMARY);
        UIManager.put("Table.gridColor", BORDER);
        UIManager.put("TableHeader.background", TABLE_HEADER_BG);
        UIManager.put("TableHeader.foreground", PRIMARY_GREEN);
        UIManager.put("ScrollPane.background", CARD);
        UIManager.put("Viewport.background", TABLE_BG);
        UIManager.put("TabbedPane.background", CARD);
        UIManager.put("TabbedPane.foreground", TEXT_PRIMARY);
        UIManager.put("TabbedPane.selected", GLASS_SURFACE);
        UIManager.put("ToolTip.background", GLASS_SURFACE);
        UIManager.put("ToolTip.foreground", TEXT_PRIMARY);
        UIManager.put("ToolTip.border", BorderFactory.createLineBorder(BORDER, 1));
    }

    public static void styleFrame(JFrame frame) {
        if (frame == null) {
            return;
        }
        frame.getContentPane().setBackground(BACKGROUND);
    }

    public static void styleDialog(JDialog dialog) {
        if (dialog == null) {
            return;
        }
        dialog.getContentPane().setBackground(BACKGROUND);
    }

    public static void stylePanel(JPanel panel) {
        if (panel == null) {
            return;
        }
        panel.setBackground(BACKGROUND);
    }

    /**
     * Creates a lightweight gradient cyber-backdrop panel with deep black & dark emerald ambience.
     */
    public static JPanel createBackdropPanel(LayoutManager layout) {
        return new BackdropPanel(layout);
    }

    /**
     * Creates a Swing-compatible translucent glassmorphism card with rounded corners,
     * subtle green glow border, and soft depth shadow.
     */
    public static GlassPanel createGlassCard() {
        return createGlassCard(null, 14, new Insets(18, 20, 18, 20));
    }

    /**
     * Creates a glassmorphism card with an optional glowing top accent bar.
     */
    public static GlassPanel createGlassCard(Color topAccent) {
        return createGlassCard(topAccent, 14, new Insets(16, 18, 16, 18));
    }

    /**
     * Creates a glassmorphism card with custom top accent, corner arc, and inner padding.
     */
    public static GlassPanel createGlassCard(Color topAccent, int arc, Insets padding) {
        GlassPanel card = new GlassPanel(arc, topAccent, true);
        card.setBorder(BorderFactory.createEmptyBorder(padding.top, padding.left, padding.bottom, padding.right));
        return card;
    }

    /**
     * Creates a sleek glass toolbar surface tailored for search/filter control bars.
     */
    public static GlassPanel createToolbarPanel() {
        GlassPanel bar = new GlassPanel(12, null, false);
        bar.setBorder(BorderFactory.createEmptyBorder(8, 10, 8, 10));
        return bar;
    }

    public static void styleLabel(JLabel label) {
        if (label != null) {
            label.setFont(FONT_BODY);
            label.setForeground(TEXT_PRIMARY);
        }
    }

    public static void styleTitleLabel(JLabel label) {
        if (label != null) {
            label.setFont(FONT_TITLE);
            label.setForeground(TEXT_PRIMARY);
        }
    }

    public static void styleSubtitleLabel(JLabel label) {
        if (label != null) {
            label.setFont(FONT_BODY);
            label.setForeground(TEXT_SECONDARY);
        }
    }

    public static void styleSectionHeader(JLabel label) {
        if (label != null) {
            label.setFont(FONT_HEADER);
            label.setForeground(PRIMARY_GREEN);
        }
    }

    public static JLabel createFieldLabel(String text) {
        JLabel label = new JLabel(text);
        label.setFont(FONT_BOLD);
        label.setForeground(TEXT_SECONDARY);
        return label;
    }

    public static void styleTextField(JTextField field) {
        if (field == null) {
            return;
        }
        field.setFont(FONT_BODY);
        field.setBackground(INPUT_BG);
        field.setForeground(TEXT_PRIMARY);
        field.setCaretColor(PRIMARY_GREEN);
        field.setSelectionColor(TABLE_SELECTION_BG);
        field.setSelectedTextColor(PRIMARY_GREEN);
        installFocusBorder(field, new Insets(7, 10, 7, 10));
    }

    public static void stylePasswordField(JPasswordField field) {
        if (field == null) {
            return;
        }
        field.setFont(FONT_BODY);
        field.setBackground(INPUT_BG);
        field.setForeground(TEXT_PRIMARY);
        field.setCaretColor(PRIMARY_GREEN);
        field.setSelectionColor(TABLE_SELECTION_BG);
        field.setSelectedTextColor(PRIMARY_GREEN);
        installFocusBorder(field, new Insets(7, 10, 7, 10));
    }

    public static void styleTextArea(JTextArea area) {
        if (area == null) {
            return;
        }
        area.setFont(FONT_BODY);
        area.setBackground(INPUT_BG);
        area.setForeground(TEXT_PRIMARY);
        area.setCaretColor(PRIMARY_GREEN);
        area.setSelectionColor(TABLE_SELECTION_BG);
        area.setSelectedTextColor(PRIMARY_GREEN);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setBorder(BorderFactory.createEmptyBorder(8, 10, 8, 10));
    }

    public static void styleComboBox(JComboBox<?> combo) {
        if (combo == null) {
            return;
        }
        combo.setFont(FONT_BODY);
        combo.setBackground(INPUT_BG);
        combo.setForeground(TEXT_PRIMARY);
        combo.setBorder(BorderFactory.createLineBorder(BORDER, 1));
        combo.setRenderer(new DefaultListCellRenderer() {
            @Override
            public Component getListCellRendererComponent(JList<?> list, Object value, int index,
                                                          boolean isSelected, boolean cellHasFocus) {
                JLabel lbl = (JLabel) super.getListCellRendererComponent(list, value, index, isSelected, cellHasFocus);
                lbl.setFont(FONT_BODY);
                lbl.setBorder(BorderFactory.createEmptyBorder(5, 8, 5, 8));
                if (isSelected) {
                    lbl.setBackground(TABLE_SELECTION_BG);
                    lbl.setForeground(PRIMARY_GREEN);
                } else {
                    lbl.setBackground(CARD);
                    lbl.setForeground(TEXT_PRIMARY);
                }
                return lbl;
            }
        });
    }

    public static void stylePrimaryButton(JButton button) {
        applyButtonStyle(button, ButtonVariant.PRIMARY, new Insets(9, 16, 9, 16));
    }

    public static void styleSecondaryButton(JButton button) {
        applyButtonStyle(button, ButtonVariant.SECONDARY, new Insets(9, 16, 9, 16));
    }

    public static void styleDangerButton(JButton button) {
        applyButtonStyle(button, ButtonVariant.DANGER, new Insets(9, 16, 9, 16));
    }

    public static void styleGhostButton(JButton button) {
        applyButtonStyle(button, ButtonVariant.GHOST, new Insets(9, 16, 9, 16));
    }

    public static void compactToolbarButton(JButton button) {
        if (button != null) {
            button.setBorder(BorderFactory.createEmptyBorder(7, 11, 7, 11));
        }
    }

    private static void applyButtonStyle(JButton button, ButtonVariant variant, Insets padding) {
        if (button == null) {
            return;
        }
        button.putClientProperty("cybershield.button.variant", variant);
        button.setUI(new GlassButtonUI(variant));
        button.setFont(FONT_BOLD);
        button.setFocusPainted(false);
        button.setContentAreaFilled(false);
        button.setOpaque(false);
        button.setRolloverEnabled(true);
        button.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        button.setBorder(BorderFactory.createEmptyBorder(padding.top, padding.left, padding.bottom, padding.right));
        switch (variant) {
            case PRIMARY -> {
                button.setBackground(PRIMARY_GREEN);
                button.setForeground(PRIMARY_TEXT_DARK);
            }
            case SECONDARY -> {
                button.setBackground(GLASS_SURFACE);
                button.setForeground(TEXT_PRIMARY);
            }
            case DANGER -> {
                button.setBackground(new Color(59, 16, 20));
                button.setForeground(new Color(255, 232, 232));
            }
            case GHOST -> {
                button.setBackground(CARD);
                button.setForeground(PRIMARY_GREEN);
            }
        }
    }

    public static void styleTable(JTable table) {
        if (table == null) {
            return;
        }
        table.setFont(FONT_BODY);
        table.setBackground(TABLE_BG);
        table.setForeground(TEXT_PRIMARY);
        table.setGridColor(BORDER);
        table.setShowHorizontalLines(true);
        table.setShowVerticalLines(true);
        table.setIntercellSpacing(new Dimension(1, 1));
        table.setRowHeight(32);
        table.setSelectionBackground(TABLE_SELECTION_BG);
        table.setSelectionForeground(TEXT_PRIMARY);
        table.setFillsViewportHeight(true);

        DefaultTableCellRenderer cellRenderer = new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable tbl, Object value, boolean isSelected,
                                                          boolean hasFocus, int row, int column) {
                super.getTableCellRendererComponent(tbl, value, isSelected, hasFocus, row, column);
                setBorder(BorderFactory.createEmptyBorder(0, 10, 0, 10));
                if (isSelected) {
                    setBackground(TABLE_SELECTION_BG);
                    setForeground(PRIMARY_GREEN);
                } else {
                    setBackground((row % 2 == 0) ? TABLE_BG : TABLE_ALT_ROW);
                    setForeground(TEXT_PRIMARY);
                }
                return this;
            }
        };
        table.setDefaultRenderer(Object.class, cellRenderer);
        table.setDefaultRenderer(Integer.class, cellRenderer);

        JTableHeader header = table.getTableHeader();
        header.setFont(FONT_BOLD);
        header.setBackground(TABLE_HEADER_BG);
        header.setForeground(PRIMARY_GREEN);
        header.setReorderingAllowed(false);
        header.setPreferredSize(new Dimension(0, 36));
        header.setDefaultRenderer(new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable tbl, Object value, boolean isSelected,
                                                          boolean hasFocus, int row, int column) {
                JLabel lbl = (JLabel) super.getTableCellRendererComponent(tbl, value, isSelected, hasFocus, row, column);
                lbl.setFont(FONT_BOLD);
                lbl.setBackground(TABLE_HEADER_BG);
                lbl.setForeground(PRIMARY_GREEN);
                lbl.setHorizontalAlignment(SwingConstants.LEFT);
                lbl.setBorder(BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 2, 1, BORDER),
                        BorderFactory.createEmptyBorder(6, 10, 6, 10)));
                return lbl;
            }
        });
    }

    public static JScrollPane createDarkScrollPane(Component view) {
        JScrollPane scroll = new JScrollPane(view);
        styleScrollPane(scroll);
        return scroll;
    }

    public static void styleScrollPane(JScrollPane scroll) {
        if (scroll == null) {
            return;
        }
        scroll.setBackground(TABLE_BG);
        scroll.setOpaque(false);
        scroll.getViewport().setBackground(TABLE_BG);
        scroll.setBorder(BorderFactory.createLineBorder(BORDER, 1));
        JScrollBar vBar = scroll.getVerticalScrollBar();
        if (vBar != null) {
            vBar.setUI(new ModernScrollBarUI());
            vBar.setPreferredSize(new Dimension(10, 0));
            vBar.setUnitIncrement(16);
        }
        JScrollBar hBar = scroll.getHorizontalScrollBar();
        if (hBar != null) {
            hBar.setUI(new ModernScrollBarUI());
            hBar.setPreferredSize(new Dimension(0, 10));
            hBar.setUnitIncrement(16);
        }
        JPanel corner = new JPanel();
        corner.setBackground(TABLE_HEADER_BG);
        scroll.setCorner(JScrollPane.UPPER_RIGHT_CORNER, corner);
    }

    public static void styleTabbedPane(JTabbedPane tabs) {
        if (tabs == null) {
            return;
        }
        tabs.setFont(FONT_BOLD);
        tabs.setBackground(CARD);
        tabs.setForeground(TEXT_PRIMARY);
        tabs.setUI(new BasicTabbedPaneUI() {
            @Override
            protected void installDefaults() {
                super.installDefaults();
                highlight = BORDER;
                lightHighlight = BORDER;
                shadow = BACKGROUND;
                darkShadow = BACKGROUND;
                focus = PRIMARY_GREEN;
            }

            @Override
            protected void paintTabBackground(Graphics g, int tabPlacement, int tabIndex,
                                              int x, int y, int w, int h, boolean isSelected) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(isSelected ? GLASS_SURFACE : SIDEBAR);
                g2.fillRoundRect(x + 2, y + 2, w - 4, h - 2, 8, 8);
                if (isSelected) {
                    g2.setColor(PRIMARY_GREEN);
                    g2.fillRect(x + 4, y + h - 3, w - 8, 2);
                }
                g2.dispose();
            }

            @Override
            protected void paintContentBorder(Graphics g, int tabPlacement, int selectedIndex) {
                g.setColor(BORDER);
                g.drawRect(0, calculateTabAreaHeight(tabPlacement, runCount, maxTabHeight),
                        tabPane.getWidth() - 1,
                        tabPane.getHeight() - calculateTabAreaHeight(tabPlacement, runCount, maxTabHeight) - 1);
            }
        });
    }

    public static Color severityColor(Severity severity) {
        if (severity == null) {
            return TEXT_SECONDARY;
        }
        return switch (severity) {
            case LOW -> PRIMARY_GREEN;
            case MEDIUM -> WARNING;
            case HIGH -> HIGH_ORANGE;
            case CRITICAL -> DANGER;
        };
    }

    public static void addFormRow(JPanel panel, GridBagConstraints gbc, int row, String labelText, JComponent field) {
        gbc.gridx = 0;
        gbc.gridy = row;
        gbc.gridwidth = 1;
        gbc.weightx = 0.35;
        panel.add(createFieldLabel(labelText), gbc);

        gbc.gridx = 1;
        gbc.weightx = 0.65;
        panel.add(field, gbc);
    }

    /**
     * Vector shield emblem icon with subtle emerald gradient and neon outline.
     */
    public static Icon createShieldLogoIcon(int size) {
        return new Icon() {
            @Override
            public void paintIcon(Component c, Graphics g, int x, int y) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.translate(x, y);

                int cx = size / 2;
                Polygon shield = new Polygon(
                        new int[] { cx, size - 4, size - 6, cx, 6, 4 },
                        new int[] { 2, Math.round(size * 0.22f), Math.round(size * 0.62f), size - 2, Math.round(size * 0.62f), Math.round(size * 0.22f) },
                        6);

                g2.setPaint(new GradientPaint(0, 0, GLASS_SURFACE, 0, size, CARD));
                g2.fillPolygon(shield);

                g2.setColor(new Color(0, 230, 118, 65));
                g2.setStroke(new BasicStroke(3.0f));
                g2.drawPolygon(shield);

                g2.setColor(PRIMARY_GREEN);
                g2.setStroke(new BasicStroke(1.6f));
                g2.drawPolygon(shield);

                // Inner cyber pulse / lock node
                int r = Math.max(4, size / 5);
                g2.drawOval(cx - r, cx - r, r * 2, r * 2);
                g2.fillOval(cx - 2, cx - 2, 4, 4);
                g2.dispose();
            }

            @Override
            public int getIconWidth() {
                return size;
            }

            @Override
            public int getIconHeight() {
                return size;
            }
        };
    }

    /**
     * Crisp 16x16 vector icons matching each CyberShield navigation view.
     */
    public static Icon createNavIcon(String panelKey, Color color, int size) {
        return new Icon() {
            @Override
            public void paintIcon(Component c, Graphics g, int x, int y) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.translate(x, y);
                g2.setColor(color);
                g2.setStroke(new BasicStroke(1.5f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));

                switch (panelKey) {
                    case DashboardFrame.PANEL_OVERVIEW -> {
                        g2.drawRoundRect(2, 2, 5, 5, 2, 2);
                        g2.drawRoundRect(9, 2, 5, 5, 2, 2);
                        g2.drawRoundRect(2, 9, 5, 5, 2, 2);
                        g2.drawRoundRect(9, 9, 5, 5, 2, 2);
                    }
                    case DashboardFrame.PANEL_REPORT -> {
                        g2.drawPolygon(new int[] { 8, 14, 2 }, new int[] { 2, 13, 13 }, 3);
                        g2.drawLine(8, 6, 8, 9);
                        g2.fillOval(7, 10, 2, 2);
                    }
                    case DashboardFrame.PANEL_INCIDENTS -> {
                        g2.drawRoundRect(2, 2, 12, 12, 3, 3);
                        g2.drawLine(5, 6, 11, 6);
                        g2.drawLine(5, 9, 11, 9);
                        g2.drawLine(5, 12, 9, 12);
                    }
                    case DashboardFrame.PANEL_INVESTIGATIONS -> {
                        g2.drawOval(2, 2, 9, 9);
                        g2.drawLine(10, 10, 14, 14);
                        g2.fillOval(5, 5, 3, 3);
                    }
                    case DashboardFrame.PANEL_USERS -> {
                        g2.drawOval(5, 2, 6, 6);
                        g2.drawArc(2, 9, 12, 7, 0, 180);
                    }
                    case DashboardFrame.PANEL_AUDIT -> {
                        g2.drawRoundRect(2, 2, 12, 12, 3, 3);
                        g2.drawLine(5, 6, 7, 8);
                        g2.drawLine(7, 8, 5, 10);
                        g2.drawLine(9, 10, 12, 10);
                    }
                    case DashboardFrame.PANEL_COMPLETION_HISTORY -> {
                        g2.drawOval(2, 2, 12, 12);
                        g2.drawLine(5, 8, 7, 10);
                        g2.drawLine(7, 10, 11, 6);
                    }
                    default -> g2.drawOval(3, 3, 10, 10);
                }
                g2.dispose();
            }

            @Override
            public int getIconWidth() {
                return size;
            }

            @Override
            public int getIconHeight() {
                return size;
            }
        };
    }

    private static void installFocusBorder(JComponent comp, Insets padding) {
        Border unfocused = BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER, 1),
                BorderFactory.createEmptyBorder(padding.top, padding.left, padding.bottom, padding.right));
        Border focused = BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(PRIMARY_GREEN, 1),
                BorderFactory.createEmptyBorder(padding.top, padding.left, padding.bottom, padding.right));
        comp.setBorder(unfocused);
        comp.addFocusListener(new FocusAdapter() {
            @Override
            public void focusGained(FocusEvent e) {
                comp.setBorder(focused);
            }

            @Override
            public void focusLost(FocusEvent e) {
                comp.setBorder(unfocused);
            }
        });
    }

    /**
     * Deep black-emerald atmospheric backdrop panel for main views.
     */
    private static final class BackdropPanel extends JPanel {
        BackdropPanel(LayoutManager layout) {
            super(layout);
            setOpaque(true);
            setBackground(BACKGROUND);
        }

        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY);
            int w = getWidth();
            int h = getHeight();
            g2.setPaint(new GradientPaint(0, 0, BACKGROUND, w, h, Color.decode("#08110C")));
            g2.fillRect(0, 0, w, h);

            if (w > 40 && h > 40) {
                float radius = Math.max(w, h) * 0.55f;
                RadialGradientPaint glow = new RadialGradientPaint(
                        new Point2D.Float(w * 0.85f, h * 0.10f),
                        radius,
                        new float[] { 0.0f, 1.0f },
                        new Color[] { new Color(0, 230, 118, 18), new Color(0, 230, 118, 0) });
                g2.setPaint(glow);
                g2.fillRect(0, 0, w, h);
            }
            g2.dispose();
        }
    }

    /**
     * Swing-compatible translucent glassmorphism card/toolbar surface with rounded corners,
     * soft shadow, subtle emerald top reflection, and optional top glow bar.
     */
    public static class GlassPanel extends JPanel {
        private final int arc;
        private final Color topAccent;
        private final boolean shadow;

        public GlassPanel(int arc, Color topAccent, boolean shadow) {
            super(new BorderLayout());
            this.arc = arc;
            this.topAccent = topAccent;
            this.shadow = shadow;
            setOpaque(false);
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);

            int w = getWidth();
            int h = getHeight();
            int pad = shadow ? 2 : 0;
            int rw = Math.max(1, w - pad * 2 - 1);
            int rh = Math.max(1, h - pad * 2 - 1);

            if (shadow && w > 8 && h > 8) {
                g2.setColor(new Color(0, 0, 0, 85));
                g2.fillRoundRect(pad + 1, pad + 3, rw, rh, arc, arc);
            }

            RoundRectangle2D shape = new RoundRectangle2D.Float(pad, pad, rw, rh, arc, arc);
            g2.setPaint(new GradientPaint(pad, pad, new Color(22, 39, 30, 232),
                    pad, pad + rh, new Color(13, 23, 18, 240)));
            g2.fill(shape);

            // Subtle top glass sheen highlight
            g2.setClip(shape);
            g2.setPaint(new GradientPaint(pad, pad, new Color(0, 230, 118, 22),
                    pad, pad + Math.min(44, rh / 2), new Color(0, 230, 118, 0)));
            g2.fillRect(pad, pad, rw, Math.min(44, rh / 2));

            if (topAccent != null) {
                g2.setColor(topAccent);
                g2.fillRect(pad, pad, rw, 3);
            }
            g2.setClip(null);

            g2.setColor(BORDER);
            g2.setStroke(new BasicStroke(1.0f));
            g2.draw(shape);
            g2.dispose();
        }
    }

    /**
     * Rounded glowing button renderer for PRIMARY, SECONDARY, DANGER, and GHOST variants.
     */
    private static final class GlassButtonUI extends BasicButtonUI {
        private final ButtonVariant variant;

        GlassButtonUI(ButtonVariant variant) {
            this.variant = variant;
        }

        @Override
        public void paint(Graphics g, JComponent c) {
            JButton b = (JButton) c;
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);

            int w = b.getWidth();
            int h = b.getHeight();
            boolean enabled = b.isEnabled();
            boolean pressed = enabled && b.getModel().isPressed();
            boolean hovered = enabled && (b.getModel().isRollover() || b.getModel().isArmed());

            Color fillTop;
            Color fillBot;
            Color borderColor;
            Color textColor;

            switch (variant) {
                case PRIMARY -> {
                    fillTop = !enabled ? new Color(22, 60, 40)
                            : pressed ? SECONDARY_GREEN
                            : hovered ? new Color(51, 255, 153)
                            : PRIMARY_GREEN;
                    fillBot = !enabled ? new Color(16, 46, 31)
                            : pressed ? new Color(0, 168, 70)
                            : hovered ? PRIMARY_GREEN
                            : SECONDARY_GREEN;
                    borderColor = !enabled ? BORDER : PRIMARY_GREEN;
                    textColor = !enabled ? TEXT_SECONDARY : PRIMARY_TEXT_DARK;
                }
                case DANGER -> {
                    fillTop = !enabled ? new Color(40, 20, 22)
                            : pressed ? new Color(145, 24, 30)
                            : hovered ? new Color(195, 38, 46)
                            : new Color(84, 20, 26);
                    fillBot = !enabled ? new Color(30, 16, 18)
                            : pressed ? new Color(110, 18, 22)
                            : hovered ? new Color(150, 28, 34)
                            : new Color(59, 14, 18);
                    borderColor = DANGER;
                    textColor = !enabled ? TEXT_SECONDARY : new Color(255, 236, 236);
                }
                case GHOST -> {
                    fillTop = hovered ? new Color(22, 42, 31, 220) : new Color(16, 27, 21, 140);
                    fillBot = pressed ? new Color(12, 26, 18, 235) : new Color(10, 18, 14, 160);
                    borderColor = hovered ? PRIMARY_GREEN : BORDER;
                    textColor = !enabled ? TEXT_SECONDARY : (hovered ? PRIMARY_GREEN : TEXT_PRIMARY);
                }
                case SECONDARY -> {
                    fillTop = !enabled ? CARD
                            : pressed ? new Color(15, 32, 23)
                            : hovered ? new Color(26, 48, 36)
                            : GLASS_SURFACE;
                    fillBot = !enabled ? SIDEBAR
                            : pressed ? new Color(10, 22, 16)
                            : hovered ? GLASS_SURFACE
                            : CARD;
                    borderColor = hovered ? SECONDARY_GREEN : BORDER;
                    textColor = !enabled ? TEXT_SECONDARY : TEXT_PRIMARY;
                }
                default -> {
                    fillTop = GLASS_SURFACE;
                    fillBot = CARD;
                    borderColor = BORDER;
                    textColor = TEXT_PRIMARY;
                }
            }

            if (hovered && variant == ButtonVariant.PRIMARY) {
                g2.setColor(new Color(0, 230, 118, 55));
                g2.fillRoundRect(0, 0, w, h, 10, 10);
            }

            int inset = 1;
            RoundRectangle2D rect = new RoundRectangle2D.Float(inset, inset, Math.max(1, w - 3), Math.max(1, h - 3), 8, 8);
            g2.setPaint(new GradientPaint(0, inset, fillTop, 0, h - inset, fillBot));
            g2.fill(rect);
            g2.setColor(borderColor);
            g2.setStroke(new BasicStroke(1.0f));
            g2.draw(rect);

            String text = b.getText();
            if (text != null && !text.isEmpty()) {
                g2.setFont(b.getFont());
                FontMetrics fm = g2.getFontMetrics();
                int textWidth = fm.stringWidth(text);
                int textX = Math.max(4, (w - textWidth) / 2);
                int textY = (h - fm.getHeight()) / 2 + fm.getAscent();
                g2.setColor(textColor);
                g2.drawString(text, textX, textY);
            }
            g2.dispose();
        }
    }

    /**
     * Minimal dark emerald custom scrollbar UI.
     */
    private static final class ModernScrollBarUI extends BasicScrollBarUI {
        @Override
        protected void configureScrollBarColors() {
            this.trackColor = SIDEBAR;
            this.thumbColor = BORDER;
            this.thumbDarkShadowColor = BORDER;
            this.thumbHighlightColor = SECONDARY_GREEN;
            this.thumbLightShadowColor = BORDER;
        }

        @Override
        protected JButton createDecreaseButton(int orientation) {
            return zeroButton();
        }

        @Override
        protected JButton createIncreaseButton(int orientation) {
            return zeroButton();
        }

        private JButton zeroButton() {
            JButton btn = new JButton();
            btn.setPreferredSize(new Dimension(0, 0));
            btn.setMinimumSize(new Dimension(0, 0));
            btn.setMaximumSize(new Dimension(0, 0));
            return btn;
        }

        @Override
        protected void paintTrack(Graphics g, JComponent c, Rectangle trackBounds) {
            g.setColor(SIDEBAR);
            g.fillRect(trackBounds.x, trackBounds.y, trackBounds.width, trackBounds.height);
        }

        @Override
        protected void paintThumb(Graphics g, JComponent c, Rectangle thumbBounds) {
            if (thumbBounds.isEmpty() || !scrollbar.isEnabled()) {
                return;
            }
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(isThumbRollover() ? SECONDARY_GREEN : BORDER);
            g2.fillRoundRect(thumbBounds.x + 2, thumbBounds.y + 2,
                    Math.max(4, thumbBounds.width - 4), Math.max(4, thumbBounds.height - 4), 6, 6);
            g2.dispose();
        }
    }
}
