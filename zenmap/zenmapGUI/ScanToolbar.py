#!/usr/bin/env python3

# ***********************IMPORTANT NMAP LICENSE TERMS************************
# *
# * The Nmap Security Scanner is (C) 1996-2026 Nmap Software LLC ("The Nmap
# * Project"). Nmap is also a registered trademark of the Nmap Project.
# *
# * This program is distributed under the terms of the Nmap Public Source
# * License (NPSL). The exact license text applying to a particular Nmap
# * release or source code control revision is contained in the LICENSE
# * file distributed with that version of Nmap or source code control
# * revision. More Nmap copyright/legal information is available from
# * https://nmap.org/book/man-legal.html, and further information on the
# * NPSL license itself can be found at https://nmap.org/npsl/ . This
# * header summarizes some key points from the Nmap license, but is no
# * substitute for the actual license text.
# *
# * Nmap is generally free for end users to download and use themselves,
# * including commercial use. It is available from https://nmap.org.
# *
# * The Nmap license generally prohibits companies from using and
# * redistributing Nmap in commercial products, but we sell a special Nmap
# * OEM Edition with a more permissive license and special features for
# * this purpose. See https://nmap.org/oem/
# *
# * If you have received a written Nmap license agreement or contract
# * stating terms other than these (such as an Nmap OEM license), you may
# * choose to use and redistribute Nmap under those terms instead.
# *
# * The official Nmap Windows builds include the Npcap software
# * (https://npcap.com) for packet capture and transmission. It is under
# * separate license terms which forbid redistribution without special
# * permission. So the official Nmap Windows builds may not be redistributed
# * without special permission (such as an Nmap OEM license).
# *
# * Source is provided to this software because we believe users have a
# * right to know exactly what a program is going to do before they run it.
# * This also allows you to audit the software for security holes.
# *
# * Source code also allows you to port Nmap to new platforms, fix bugs, and
# * add new features. You are highly encouraged to submit your changes as a
# * Github PR or by email to the dev@nmap.org mailing list for possible
# * incorporation into the main distribution. Unless you specify otherwise, it
# * is understood that you are offering us very broad rights to use your
# * submissions as described in the Nmap Public Source License Contributor
# * Agreement. This is important because we fund the project by selling licenses
# * with various terms, and also because the inability to relicense code has
# * caused devastating problems for other Free Software projects (such as KDE
# * and NASM).
# *
# * The free version of Nmap is distributed in the hope that it will be
# * useful, but WITHOUT ANY WARRANTY; without even the implied warranty of
# * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. Warranties,
# * indemnification and commercial support are all available through the
# * Npcap OEM program--see https://nmap.org/oem/
# *
# ***************************************************************************/

import threading
import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk, Pango

from zenmapGUI.higwidgets.higboxes import HIGHBox, HIGVBox
from zenmapGUI.higwidgets.higlabels import HIGEntryLabel

import zenmapCore.I18N  # lgtm[py/unused-import]
from zenmapCore.ProxySupport import (
    ProxySettings,
    test_proxy_connection,
    validate_proxy_settings,
)
from zenmapCore.UmitConf import ProxyConfig
from zenmapCore.UmitLogging import log

from zenmapGUI.ProfileCombo import ProfileCombo
from zenmapGUI.TargetCombo import TargetCombo


class ScanCommandToolbar(HIGHBox):
    """This class builds the toolbar devoted to Command entry. It allows you to
    retrieve and edit the current command entered."""
    def __init__(self):
        """Initialize command toolbar"""
        HIGHBox.__init__(self)

        self.command_label = HIGEntryLabel(_("Command:"))
        self.command_entry = Gtk.Entry()

        self._pack_noexpand_nofill(self.command_label)
        self._pack_expand_fill(self.command_entry)

    def get_command(self):
        """Retrieve command entry"""
        return self.command_entry.get_text()

    def set_command(self, command):
        """Set a command entry"""
        self.command_entry.set_text(command)

    command = property(get_command, set_command)


class ScanProxyToolbar(HIGVBox):
    """Toolbar for configuring and testing an HTTP/SOCKS4/SOCKS5 proxy used
    via proxychains4 for Zenmap scans."""

    PROXY_TYPES = (
        ("socks5", "SOCKS5"),
        ("http", "HTTP"),
        ("socks4", "SOCKS4"),
    )

    DEFAULT_PORTS = {
        "socks5": "10000",
        "http": "8080",
        "socks4": "1080",
    }

    def __init__(self, proxy_config=None):
        HIGVBox.__init__(self)
        self.set_spacing(4)
        self.proxy_config = proxy_config if proxy_config is not None else ProxyConfig()
        self._username = self.proxy_config.username
        self._password = self.proxy_config.password
        self._proxychains_path = self.proxy_config.proxychains_path
        self._loading = True

        self.primary_row = HIGHBox()
        self.options_row = HIGHBox()

        self.proxy_enabled_check = Gtk.CheckButton.new_with_label(_("Use Proxy"))

        self.type_label = HIGEntryLabel(_("Type:"))
        self.type_combo = Gtk.ComboBoxText()
        for type_id, label in self.PROXY_TYPES:
            self.type_combo.append(type_id, label)

        self.host_label = HIGEntryLabel(_("Host:"))
        self.host_entry = Gtk.Entry()
        self.host_entry.set_placeholder_text("192.168.31.204")
        self.host_entry.set_width_chars(16)

        self.port_label = HIGEntryLabel(_("Port:"))
        self.port_entry = Gtk.Entry()
        self.port_entry.set_placeholder_text("10000")
        self.port_entry.set_width_chars(6)

        self.test_button = Gtk.Button.new_with_label(_("Test"))

        self.status_label = Gtk.Label(label="")
        self.status_label.set_xalign(0.0)
        self.status_label.set_ellipsize(Pango.EllipsizeMode.END)

        self.concurrency_label = HIGEntryLabel(_("Concurrency:"))
        self.concurrency_spin = Gtk.SpinButton.new_with_range(0, 1000, 10)
        self.concurrency_spin.set_numeric(True)
        self.concurrency_spin.set_width_chars(4)
        self.concurrency_spin.set_tooltip_text(
            _("Minimum concurrent probes (--min-parallelism). Set 0 for Nmap default.")
        )

        self.max_retries_label = HIGEntryLabel(_("Max Retries:"))
        self.max_retries_spin = Gtk.SpinButton.new_with_range(0, 20, 1)
        self.max_retries_spin.set_numeric(True)
        self.max_retries_spin.set_width_chars(3)
        self.max_retries_spin.set_tooltip_text(
            _("Maximum probe retries (--max-retries). Lower values prevent stalls on slow/dead exits.")
        )

        self.proxy_dns_check = Gtk.CheckButton.new_with_label(_("Remote DNS"))
        self.auth_button = Gtk.Button.new_with_label(_("Auth..."))

        self.primary_row._pack_noexpand_nofill(self.proxy_enabled_check)
        self.primary_row._pack_noexpand_nofill(self.type_label)
        self.primary_row._pack_noexpand_nofill(self.type_combo)
        self.primary_row._pack_noexpand_nofill(self.host_label)
        self.primary_row._pack_noexpand_nofill(self.host_entry)
        self.primary_row._pack_noexpand_nofill(self.port_label)
        self.primary_row._pack_noexpand_nofill(self.port_entry)
        self.primary_row._pack_noexpand_nofill(self.test_button)
        self.primary_row._pack_expand_fill(self.status_label)

        self.options_row._pack_noexpand_nofill(self.concurrency_label)
        self.options_row._pack_noexpand_nofill(self.concurrency_spin)
        self.options_row._pack_noexpand_nofill(self.max_retries_label)
        self.options_row._pack_noexpand_nofill(self.max_retries_spin)
        self.options_row._pack_noexpand_nofill(self.proxy_dns_check)
        self.options_row._pack_noexpand_nofill(self.auth_button)

        self._pack_noexpand_nofill(self.primary_row)
        self._pack_noexpand_nofill(self.options_row)

        self._load_from_config()
        self._loading = False

        self.proxy_enabled_check.connect("toggled", self._on_enabled_toggled)
        self.type_combo.connect("changed", self._on_type_changed)
        self.host_entry.connect("focus-out-event", self._on_field_focus_out)
        self.port_entry.connect("focus-out-event", self._on_field_focus_out)
        self.concurrency_spin.connect("value-changed", self._on_setting_changed)
        self.max_retries_spin.connect("value-changed", self._on_setting_changed)
        self.proxy_dns_check.connect("toggled", self._on_setting_changed)
        self.auth_button.connect("clicked", self._on_auth_clicked)
        self.test_button.connect("clicked", self._on_test_clicked)

        self._update_sensitivity()
        self._update_auth_label()

    def _load_from_config(self):
        self.proxy_enabled_check.set_active(self.proxy_config.enabled)
        self.type_combo.set_active_id(self.proxy_config.proxy_type)
        if self.type_combo.get_active_id() is None:
            self.type_combo.set_active_id("socks5")
        self.host_entry.set_text(self.proxy_config.host)
        self.port_entry.set_text(str(self.proxy_config.port))
        self.concurrency_spin.set_value(self.proxy_config.concurrency)
        self.max_retries_spin.set_value(max(0, self.proxy_config.max_retries))
        self.proxy_dns_check.set_active(self.proxy_config.proxy_dns)

    def _update_sensitivity(self):
        enabled = self.proxy_enabled_check.get_active()
        for widget in (
            self.type_label,
            self.type_combo,
            self.host_label,
            self.host_entry,
            self.port_label,
            self.port_entry,
            self.concurrency_label,
            self.concurrency_spin,
            self.max_retries_label,
            self.max_retries_spin,
            self.proxy_dns_check,
            self.auth_button,
            self.test_button,
        ):
            widget.set_sensitive(enabled)

    def _update_auth_label(self):
        if self._username and self._password:
            self.auth_button.set_label(_("Auth*"))
        else:
            self.auth_button.set_label(_("Auth..."))

    def _on_enabled_toggled(self, widget):
        self._update_sensitivity()
        if not self.proxy_enabled_check.get_active():
            self.status_label.set_text("")
        if not self._loading:
            self.save_config()

    def _on_type_changed(self, widget):
        ptype = self.type_combo.get_active_id() or "socks5"
        if not self.port_entry.get_text().strip():
            self.port_entry.set_text(self.DEFAULT_PORTS.get(ptype, "10000"))
        if not self._loading:
            self.save_config()

    def _on_field_focus_out(self, widget, event):
        if not self._loading:
            self.save_config()
        return False

    def _on_setting_changed(self, widget):
        if not self._loading:
            self.save_config()

    def _on_auth_clicked(self, widget):
        parent = self.get_toplevel()
        if not isinstance(parent, Gtk.Window):
            parent = None
        dialog = Gtk.Dialog(
            title=_("Proxy Authentication"),
            transient_for=parent,
            flags=Gtk.DialogFlags.MODAL | Gtk.DialogFlags.DESTROY_WITH_PARENT,
        )
        dialog.add_buttons(
            Gtk.STOCK_CANCEL, Gtk.ResponseType.CANCEL,
            Gtk.STOCK_OK, Gtk.ResponseType.OK,
        )
        box = dialog.get_content_area()
        box.set_border_width(8)
        box.set_spacing(6)

        grid = Gtk.Grid(column_spacing=8, row_spacing=6)
        user_label = Gtk.Label(label=_("Username:"), xalign=0.0)
        user_entry = Gtk.Entry()
        user_entry.set_text(self._username)
        pass_label = Gtk.Label(label=_("Password:"), xalign=0.0)
        pass_entry = Gtk.Entry()
        pass_entry.set_visibility(False)
        pass_entry.set_text(self._password)

        grid.attach(user_label, 0, 0, 1, 1)
        grid.attach(user_entry, 1, 0, 1, 1)
        grid.attach(pass_label, 0, 1, 1, 1)
        grid.attach(pass_entry, 1, 1, 1, 1)
        box.add(grid)
        dialog.show_all()

        response = dialog.run()
        if response == Gtk.ResponseType.OK:
            self._username = user_entry.get_text()
            self._password = pass_entry.get_text()
            self._update_auth_label()
            self.save_config()
        dialog.destroy()

    def set_status(self, message, ok=None):
        escaped = GLib.markup_escape_text(message)
        if ok is True:
            self.status_label.set_markup(
                '<span foreground="#1a7f37">%s</span>' % escaped
            )
        elif ok is False:
            self.status_label.set_markup(
                '<span foreground="#cf222e">%s</span>' % escaped
            )
        else:
            self.status_label.set_text(message)

    def _on_test_clicked(self, widget):
        try:
            settings = self.get_proxy_settings(validate=True)
        except ValueError as exc:
            self.set_status(str(exc), ok=False)
            return

        self.save_config()
        self.test_button.set_sensitive(False)
        self.set_status(_("Testing %s...") % settings.display_url(), ok=None)

        def worker():
            ok, msg = test_proxy_connection(settings, timeout=5.0)
            GLib.idle_add(self._finish_test, ok, msg)

        threading.Thread(target=worker, daemon=True).start()

    def _finish_test(self, ok, message):
        self.test_button.set_sensitive(self.proxy_enabled_check.get_active())
        self.set_status(message, ok=ok)
        return False

    def get_proxy_settings(self, validate=False):
        enabled = self.proxy_enabled_check.get_active()
        ptype = self.type_combo.get_active_id() or "socks5"
        host = self.host_entry.get_text().strip()
        port_text = self.port_entry.get_text().strip()

        if port_text == "":
            port = self.proxy_config.port if not (validate or enabled) else 0
        else:
            try:
                port = int(port_text)
            except ValueError as exc:
                if validate or enabled:
                    raise ValueError(
                        "Proxy port must be an integer between 1 and 65535."
                    ) from exc
                port = self.proxy_config.port

        settings = ProxySettings(
            enabled=enabled,
            proxy_type=ptype,
            host=host,
            port=port,
            proxy_dns=self.proxy_dns_check.get_active(),
            username=self._username,
            password=self._password,
            proxychains_path=self._proxychains_path,
            concurrency=self.concurrency_spin.get_value_as_int(),
            max_retries=self.max_retries_spin.get_value_as_int(),
        )
        if validate or enabled:
            validate_proxy_settings(settings)
        return settings

    def save_config(self):
        try:
            settings = self.get_proxy_settings(validate=False)
        except ValueError:
            # Do not overwrite saved config with partially typed invalid port/host.
            return
        try:
            self.proxy_config.from_settings(settings)
            self.proxy_config.save_changes()
        except OSError as exc:
            log.debug(">>> Error saving proxy config: %s" % str(exc))


class ScanToolbar(HIGHBox):
    """
    This function regards the Scanning Toolbar, which includes
    the Target and Profile editable fields/dropdown boxes, as well as
    the Scan button and assigns events and and actions associated with
    each.
    """
    def __init__(self):
        """Initialize Scan Toolbar, including Events, and packing all
        of the GUI elements in layout"""
        HIGHBox.__init__(self)

        self._create_target()
        self._create_profile()

        self.scan_button = Gtk.Button.new_with_label(_("Scan"))
        self.cancel_button = Gtk.Button.new_with_label(_("Cancel"))

        self._pack_noexpand_nofill(self.target_label)
        self._pack_expand_fill(self.target_entry)

        self._pack_noexpand_nofill(self.profile_label)
        self._pack_expand_fill(self.profile_entry)

        self._pack_noexpand_nofill(self.scan_button)
        self._pack_noexpand_nofill(self.cancel_button)

        # Skip over the dropdown arrow so you can tab to the profile entry.
        self.target_entry.get_child().connect('focus-out-event',
                        lambda w, e: self.profile_entry.grab_focus())

        self.target_entry.get_child().connect('activate',
                        lambda x: self.profile_entry.grab_focus())
        self.profile_entry.get_child().connect('activate',
                        lambda x: self.scan_button.clicked())

    def _create_target(self):
        """Create a target and update the list"""
        self.target_label = HIGEntryLabel(_("Target:"))
        self.target_entry = TargetCombo()

        self.update_target_list()

    def _create_profile(self):
        """Create new profile and update list"""
        self.profile_label = HIGEntryLabel(_('Profile:'))
        self.profile_entry = ProfileCombo()

        self.update()

    def update_target_list(self):
        self.target_entry.update()

    def add_new_target(self, target):
        self.target_entry.add_new_target(target)

    def get_selected_target(self):
        """Return currently selected target"""
        return self.target_entry.selected_target

    def set_selected_target(self, target):
        """Modify currently selected target"""
        self.target_entry.selected_target = target

    def update(self):
        self.profile_entry.update()

    def set_profiles(self, profiles):
        """Modify profile"""
        self.profile_entry.set_profiles(profiles)

    def get_selected_profile(self):
        """Return currently selected profile"""
        return self.profile_entry.selected_profile

    def set_selected_profile(self, profile):
        """Modify currently selected profile"""
        self.profile_entry.selected_profile = profile

    selected_profile = property(get_selected_profile, set_selected_profile)
    selected_target = property(get_selected_target, set_selected_target)

if __name__ == "__main__":
    w = Gtk.Window()
    box = Gtk.Box.new(Gtk.Orientation.VERTICAL, 0)
    w.add(box)

    stool = ScanToolbar()
    sctool = ScanCommandToolbar()

    box.pack_start(stool, True, True, 0)
    box.pack_start(sctool, True, True, 0)

    w.connect("delete-event", lambda x, y: Gtk.main_quit())
    w.show_all()
    Gtk.main()
