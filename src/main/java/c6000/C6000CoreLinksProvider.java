// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.awt.*;
import java.awt.event.*;
import java.util.*;
import java.util.List;
import java.util.stream.Stream;
import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.table.AbstractTableModel;
import docking.*;
import docking.action.MenuData;
import docking.widgets.table.GTable;
import ghidra.app.context.*;
import ghidra.app.services.*;
import ghidra.framework.plugintool.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramLocation;
import ghidra.util.HelpLocation;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.*;

/** Lists the handoffs between an open ARM program and an open C6000 program, and jumps across them. */
final class C6000CoreLinksProvider extends ComponentProviderAdapter {
    static final String NAME = "C6000 Cross-Core Links";
    private static final String GO = "Go to Other Core";

    private final C6000Plugin plugin;
    private final JPanel panel = new JPanel(new BorderLayout(8, 8));
    private final JComboBox<Choice> armChoice = new JComboBox<>(), dspChoice = new JComboBox<>();
    private final JButton find = new JButton("Find links");
    private final JTextArea status = new JTextArea(3, 60);
    private final JLabel mapSource = new JLabel(" ");
    private final LinkModel links = new LinkModel();
    private final RegionModel regions = new RegionModel();
    private final GTable table = new GTable(links);
    private final UseModel uses = new UseModel();
    private final GTable useTable = new GTable(uses);
    private final List<ProgramContextAction> actions = new ArrayList<>();
    private Program arm, dsp, followed;
    private boolean disposed;

    private record Choice(Program program) {
        @Override public String toString() { return program.getName(); }
    }

    C6000CoreLinksProvider(C6000Plugin plugin) {
        super(plugin.pluginTool(), NAME, plugin.getName());
        this.plugin = plugin;
        setTitle(NAME);
        setDefaultWindowPosition(WindowPosition.BOTTOM);
        setHelpLocation(new HelpLocation("C6000", "CoreLinks"));

        var choices = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        choices.add(new JLabel("ARM program:"));choices.add(armChoice);
        choices.add(new JLabel("DSP program:"));choices.add(dspChoice);
        choices.add(find);
        armChoice.getAccessibleContext().setAccessibleName("ARM program");
        dspChoice.getAccessibleContext().setAccessibleName("DSP program");
        find.setToolTipText("Compare the two programs; neither is changed");
        find.addActionListener(e -> find());

        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        int[] widths = {90, 90, 270, 290, 80, 260};
        for (int column = 0; column < widths.length; column++) table.getColumnModel().getColumn(column).setPreferredWidth(widths[column]);
        table.getAccessibleContext().setAccessibleName("Cross-core handoffs");
        table.setToolTipText("Double-click a row to jump to the core you are not on, or an address to go to that address");
        table.addMouseListener(new MouseAdapter() {
            @Override public void mouseClicked(MouseEvent event) {
                int row = table.rowAtPoint(event.getPoint()), column = table.columnAtPoint(event.getPoint());
                if (event.getClickCount() == 2 && SwingUtilities.isLeftMouseButton(event) && row >= 0)
                    open(links.rows.get(table.convertRowIndexToModel(row)), table.convertColumnIndexToModel(column));
            }
        });
        table.getSelectionModel().addListSelectionListener(event -> { if (!event.getValueIsAdjusting()) showUses(); });

        useTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        useTable.getAccessibleContext().setAccessibleName("Buffer use");
        useTable.setToolTipText("Double-click a row to go to that code");
        useTable.addMouseListener(new MouseAdapter() {
            @Override public void mouseClicked(MouseEvent event) {
                int row = useTable.rowAtPoint(event.getPoint());
                if (event.getClickCount() != 2 || !SwingUtilities.isLeftMouseButton(event) || row < 0) return;
                var use = uses.rows.get(useTable.convertRowIndexToModel(row));
                goTo(use.arm() ? arm : dsp, use.use().address());
            }
        });
        var buffers = new JPanel(new BorderLayout(4, 4));
        buffers.add(new JLabel("Code that fills and reads the selected link's buffer:"), BorderLayout.NORTH);
        buffers.add(new JScrollPane(useTable), BorderLayout.CENTER);
        var handoffs = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(table), buffers);
        handoffs.setResizeWeight(0.5);handoffs.setBorder(null);
        table.setPreferredScrollableViewportSize(new Dimension(700, 120));
        useTable.setPreferredScrollableViewportSize(new Dimension(700, 120));
        var map = new JPanel(new BorderLayout(4, 4));
        map.add(mapSource, BorderLayout.NORTH);map.add(new JScrollPane(new GTable(regions)), BorderLayout.CENTER);
        var tabs = new JTabbedPane();
        tabs.addTab("Handoffs", handoffs);tabs.addTab("Memory map", map);

        status.setEditable(false);status.setLineWrap(true);status.setWrapStyleWord(true);
        status.setBackground(panel.getBackground());status.setFont(new JLabel().getFont());
        status.getAccessibleContext().setAccessibleName("Cross-core search result");
        panel.setBorder(new EmptyBorder(8, 8, 8, 8));
        panel.add(choices, BorderLayout.NORTH);panel.add(tabs, BorderLayout.CENTER);panel.add(status, BorderLayout.SOUTH);

        action("Show " + NAME, "Cross-Core Links", false, context -> true, context -> { refresh();getTool().showComponentProvider(this, true); });
        action(GO, GO, true, context -> !linksAt(context).isEmpty(), this::goToOtherCore);
        addToTool();
        refresh();
    }

    private void action(String name, String item, boolean popup, java.util.function.Predicate<ProgramActionContext> enabled,
            java.util.function.Consumer<ProgramActionContext> perform) {
        var action = new ProgramContextAction(name, plugin.getName()) {
            @Override protected boolean isEnabledForContext(ProgramActionContext context) {
                return supported(context.getProgram()) && enabled.test(context);
            }
            @Override public void actionPerformed(ProgramActionContext context) { perform.accept(context); }
        };
        action.setContextClass(ProgramActionContext.class, true);
        action.addToWindowWhen(ProgramActionContext.class);
        action.setMenuBarData(new MenuData(new String[] {"Analysis", "C6000", item}, null, "C6000 Cores"));
        if (popup) action.setPopupMenuData(new MenuData(new String[] {"C6000", item}, null, "C6000 Cores"));
        action.setHelpLocation(new HelpLocation("C6000", "CoreLinks"));
        getTool().addAction(action);actions.add(action);
    }

    private static boolean supported(Program program) {
        return program != null && !program.isClosed() && (C6000CoreLinks.isArm(program) || C6000PacketContext.isC6000(program));
    }

    @Override public JComponent getComponent() { return panel; }

    void dispose() {
        disposed = true;
        for (var action : actions) { getTool().removeAction(action);action.dispose(); }
        actions.clear();
        links.rows = List.of();uses.rows = List.of();arm = dsp = followed = null;
        armChoice.removeAllItems();dspChoice.removeAllItems();
        table.dispose();useTable.dispose();
        removeFromTool();
    }

    // ---- Choosing and comparing programs ----

    /** Follow the open programs; links to a program that has closed are dropped. */
    void refresh() {
        if (disposed) return;
        var manager = getTool().getService(ProgramManager.class);
        var open = manager == null ? List.<Program>of() : List.of(manager.getAllOpenPrograms());
        offer(armChoice, open.stream().filter(C6000CoreLinks::isArm));
        offer(dspChoice, open.stream().filter(C6000PacketContext::isC6000));
        followed = plugin.program();
        boolean ready = armChoice.getItemCount() > 0 && dspChoice.getItemCount() > 0;
        find.setEnabled(ready);
        if (arm != null && (!open.contains(arm) || !open.contains(dsp))) {
            arm = dsp = null;
            show(List.of(), List.of(), " ");
            status.setText("One of the linked programs was closed.");
        }
        if (arm == null && !ready) status.setText("Open an ARM program and a C6000 program in this tool to compare them.");
        else if (arm == null && status.getText().startsWith("Open an ARM")) status.setText("Choose Find links to compare the two programs.");
    }

    private void offer(JComboBox<Choice> box, Stream<Program> programs) {
        var selected = box.getSelectedItem();
        var choices = programs.map(Choice::new).toList();
        // Select a program when it becomes active, but keep a later choice while the cursor moves.
        var active = plugin.program() == followed ? null : new Choice(plugin.program());
        boolean same = box.getItemCount() == choices.size();
        for (int i = 0; same && i < choices.size(); i++) same = box.getItemAt(i).equals(choices.get(i));
        if (!same) {
            box.setModel(new DefaultComboBoxModel<>(choices.toArray(Choice[]::new)));
            if (choices.contains(selected)) box.setSelectedItem(selected);
        }
        if (choices.contains(active)) box.setSelectedItem(active);
    }

    private void find() {
        if (!(armChoice.getSelectedItem() instanceof Choice armPick) || !(dspChoice.getSelectedItem() instanceof Choice dspPick)) return;
        Program armProgram = armPick.program(), dspProgram = dspPick.program();
        find.setEnabled(false);
        status.setText("Comparing " + armProgram.getName() + " and " + dspProgram.getName() + "...");
        getTool().execute(new Task("Find cross-core links", true, false, false) {
            { armProgram.addConsumer(this);dspProgram.addConsumer(this); }
            @Override public void run(TaskMonitor monitor) {
                C6000CoreLinks.Result result = null;
                String failure = null;
                try { result = C6000CoreLinks.find(armProgram, dspProgram, monitor);
                } catch (CancelledException cancelled) { failure = "Search cancelled.";
                } catch (RuntimeException failed) { failure = "Search failed: " + failed;
                } finally { armProgram.release(this);dspProgram.release(this); }
                var found = result;var message = failure;
                SwingUtilities.invokeLater(() -> report(armProgram, dspProgram, found, message));
            }
        });
    }

    private void report(Program armProgram, Program dspProgram, C6000CoreLinks.Result result, String failure) {
        if (disposed) return;
        find.setEnabled(true);
        if (result == null) { status.setText(failure);return; }
        arm = armProgram;dsp = dspProgram;
        show(result.links(), result.map().regions(), result.map().source());
        var text = new StringBuilder(result.links().isEmpty()
            ? "No DSPLink handoffs found. Stripped programs need the DSPLink functions, such as CHNL_issue, MSGQ_open and SIO_create, named first."
            : result.links().size() + (result.links().size() == 1 ? " link" : " links") + " found.");
        for (String note : result.notes()) text.append('\n').append(note);
        status.setText(text.toString());status.setCaretPosition(0);
        refresh();
        getTool().contextChanged(this);
    }

    private void show(List<C6000CoreLinks.Link> found, List<C6000CoreMap.Region> map, String source) {
        links.rows = found;links.fireTableDataChanged();
        if (!found.isEmpty()) table.selectRow(0);
        showUses();
        regions.rows = map;regions.fireTableDataChanged();
        mapSource.setText(source);
    }

    private void showUses() {
        int row = table.getSelectedRow();
        var link = row < 0 || row >= links.rows.size() ? null : links.rows.get(table.convertRowIndexToModel(row));
        var rows = new ArrayList<CoreUse>();
        if (link != null) {
            for (var use : link.armUses()) rows.add(new CoreUse(true, use));
            for (var use : link.dspUses()) rows.add(new CoreUse(false, use));
            // The filling side first, as the data flows.
            if (link.direction() == C6000CoreLinks.Direction.TO_ARM) rows.sort(Comparator.comparing(CoreUse::arm));
        }
        uses.rows = rows;uses.fireTableDataChanged();
    }

    // ---- Jumping ----

    private C6000CoreLinks.Endpoint here(C6000CoreLinks.Link link, Program program) {
        return program == arm ? link.arm() : program == dsp ? link.dsp() : null;
    }

    private List<C6000CoreLinks.Use> usesHere(C6000CoreLinks.Link link, Program program) {
        return program == arm ? link.armUses() : link.dspUses();
    }

    /** Links at this instruction, or whose buffer it uses, or else all those in this function. */
    private List<C6000CoreLinks.Link> linksAt(ProgramActionContext context) {
        Program program = context.getProgram();
        if (arm == null || program != arm && program != dsp) return List.of();
        Address at = context instanceof ProgramLocationActionContext location ? location.getAddress()
            : program == plugin.program() && plugin.location() != null ? plugin.location().getAddress() : null;
        if (at == null) return List.of();
        var exact = links.rows.stream().filter(link -> here(link, program).address().equals(at)).toList();
        if (!exact.isEmpty()) return exact;
        var using = links.rows.stream().filter(link -> usesHere(link, program).stream().anyMatch(use -> use.address().equals(at))).toList();
        if (!using.isEmpty()) return using;
        var function = program.getFunctionManager().getFunctionContaining(at);
        return function == null ? List.of()
            : links.rows.stream().filter(link -> function.getBody().contains(here(link, program).address())).toList();
    }

    private void goToOtherCore(ProgramActionContext context) {
        var found = linksAt(context);
        Program other = context.getProgram() == arm ? dsp : arm;
        var targets = found.stream().map(link -> here(link, other).address()).distinct().toList();
        if (targets.size() == 1) { goTo(other, targets.get(0));return; }
        // Several places to go: show them and let the person choose.
        getTool().showComponentProvider(this, true);
        int row = table.convertRowIndexToView(links.rows.indexOf(found.get(0)));
        table.selectRow(row);table.scrollToSelectedRow();
        status.setText(targets.size() + " places on the other core match. Double-click one to go there.");
    }

    private void open(C6000CoreLinks.Link link, int column) {
        Program target = column == LinkModel.ARM ? arm : column == LinkModel.DSP ? dsp : plugin.program() == dsp ? arm : dsp;
        goTo(target, here(link, target).address());
    }

    private void goTo(Program program, Address address) {
        var service = getTool().getService(GoToService.class);
        if (program.isClosed() || service == null || !service.goTo(new ProgramLocation(program, address), program))
            status.setText("Cannot go to " + address + " in " + program.getName() + ".");
    }

    // ---- Tables ----

    private static String describe(C6000CoreLinks.Endpoint end) {
        return end.address() + "  " + end.function() + (end.call().equals("entry point") ? " (entry point)" : ": " + end.call());
    }

    private static final class LinkModel extends AbstractTableModel {
        static final int ARM = 2, DSP = 3;
        private static final String[] COLUMNS = {"Handoff", "Direction", "ARM", "DSP", "Confidence", "Why"};
        private List<C6000CoreLinks.Link> rows = List.of();
        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return COLUMNS.length; }
        @Override public String getColumnName(int column) { return COLUMNS[column]; }
        @Override public Object getValueAt(int row, int column) {
            var link = rows.get(row);
            return switch (column) {
                case 0 -> link.handoff();
                case 1 -> link.direction() == C6000CoreLinks.Direction.TO_DSP ? "ARM to DSP" : "DSP to ARM";
                case ARM -> describe(link.arm());
                case DSP -> describe(link.dsp());
                case 4 -> link.confidence() == C6000CoreLinks.Confidence.CERTAIN ? "Certain" : "Likely";
                default -> link.reason();
            };
        }
    }

    private record CoreUse(boolean arm, C6000CoreLinks.Use use) {}

    private static final class UseModel extends AbstractTableModel {
        private static final String[] COLUMNS = {"Core", "Address", "Function", "Use"};
        private List<CoreUse> rows = List.of();
        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return COLUMNS.length; }
        @Override public String getColumnName(int column) { return COLUMNS[column]; }
        @Override public Object getValueAt(int row, int column) {
            var use = rows.get(row).use();
            return switch (column) {
                case 0 -> rows.get(row).arm() ? "ARM" : "DSP";
                case 1 -> use.address().toString();
                case 2 -> use.function();
                default -> switch (use.access()) {
                    case WRITES -> "Fills (" + use.how() + ")";
                    case READS -> "Reads (" + use.how() + ")";
                    case PASSES -> "Passes it to " + use.how();
                };
            };
        }
    }

    private static final class RegionModel extends AbstractTableModel {
        private static final String[] COLUMNS = {"Region", "ARM physical address", "DSP address", "Size"};
        private List<C6000CoreMap.Region> rows = List.of();
        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return COLUMNS.length; }
        @Override public String getColumnName(int column) { return COLUMNS[column]; }
        @Override public Object getValueAt(int row, int column) {
            var region = rows.get(row);
            return switch (column) {
                case 0 -> region.name();
                case 1 -> String.format("%08x", region.arm());
                case 2 -> String.format("%08x", region.dsp());
                default -> String.format("0x%x", region.size());
            };
        }
    }
}
