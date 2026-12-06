"""12. Comprehensive Appearance, Typography, Accessibility, and Security Settings view."""

from __future__ import annotations

from typing import Optional

from PyQt5 import QtCore, QtGui, QtWidgets

from desktop.client import NetmonApiClient, run_async
from desktop.components import GlassCard, SortableTable
from desktop.settings import ACCENT_PRESETS, DesktopSettings
from desktop.themes.engine import ThemePalette
from desktop.views.base import BaseView


class SettingsView(BaseView):
    """Live customization of theme, accents, transparency, typography, accessibility, and API tokens."""

    settings_updated = QtCore.pyqtSignal(object)

    def __init__(
        self,
        api: NetmonApiClient,
        settings: DesktopSettings,
        palette: ThemePalette,
        parent: Optional[QtWidgets.QWidget] = None,
    ) -> None:
        super().__init__(api, palette, parent)
        self.settings = settings

        t = QtWidgets.QLabel("Settings & Customization")
        t.setObjectName("SectionTitle")
        self.page_layout.addWidget(t)

        # Appearance card
        app_card = GlassCard(
            "Appearance & Liquid Glass",
            "Changes apply immediately across all panels and persist across restarts.",
        )
        app_form = QtWidgets.QFormLayout()

        self.cmb_theme = QtWidgets.QComboBox()
        self.cmb_theme.addItems(["dark", "light", "system"])
        self.cmb_theme.setCurrentText(settings.theme_mode)
        self.cmb_theme.currentTextChanged.connect(self._emit_live)

        accent_row = QtWidgets.QHBoxLayout()
        self.cmb_preset = QtWidgets.QComboBox()
        for name, hx in ACCENT_PRESETS.items():
            self.cmb_preset.addItem(f"{name} ({hx})", hx)
        self.ed_hex = QtWidgets.QLineEdit(settings.accent_color)
        self.ed_hex.setMaximumWidth(110)
        btn_pick = QtWidgets.QPushButton("Pick Color")
        btn_pick.clicked.connect(self._pick_color)
        self.cmb_preset.currentIndexChanged.connect(self._preset_selected)
        self.ed_hex.editingFinished.connect(self._emit_live)
        accent_row.addWidget(self.cmb_preset)
        accent_row.addWidget(self.ed_hex)
        accent_row.addWidget(btn_pick)

        self.sld_trans = QtWidgets.QSlider(QtCore.Qt.Horizontal)
        self.sld_trans.setRange(0, 100)
        self.sld_trans.setValue(settings.transparency_intensity)
        self.sld_trans.valueChanged.connect(self._emit_live)

        self.cmb_density = QtWidgets.QComboBox()
        self.cmb_density.addItems(["compact", "comfortable", "spacious"])
        self.cmb_density.setCurrentText(settings.interface_density)
        self.cmb_density.currentTextChanged.connect(self._emit_live)

        app_form.addRow("Theme Mode", self.cmb_theme)
        app_form.addRow("Accent Color", accent_row)
        app_form.addRow("Transparency Intensity", self.sld_trans)
        app_form.addRow("Interface Density", self.cmb_density)
        app_card.body_layout().addLayout(app_form)
        self.page_layout.addWidget(app_card)

        # Typography card
        typo_card = GlassCard("Typography & Scaling")
        typo_form = QtWidgets.QFormLayout()

        self.cmb_font = QtWidgets.QFontComboBox()
        if settings.font_family:
            self.cmb_font.setCurrentFont(QtGui.QFont(settings.font_family))
        self.cmb_font.currentFontChanged.connect(self._emit_live)

        self.sp_font_size = QtWidgets.QSpinBox()
        self.sp_font_size.setRange(9, 20)
        self.sp_font_size.setValue(settings.font_size)
        self.sp_font_size.valueChanged.connect(self._emit_live)

        self.cmb_weight = QtWidgets.QComboBox()
        self.cmb_weight.addItems(["light", "regular", "medium", "semibold", "bold"])
        self.cmb_weight.setCurrentText(settings.font_weight)
        self.cmb_weight.currentTextChanged.connect(self._emit_live)

        self.cmb_mono = QtWidgets.QFontComboBox()
        self.cmb_mono.setFontFilters(QtWidgets.QFontComboBox.MonospacedFonts)
        if settings.monospace_font:
            self.cmb_mono.setCurrentFont(QtGui.QFont(settings.monospace_font))
        self.cmb_mono.currentFontChanged.connect(self._emit_live)

        self.sp_scale = QtWidgets.QDoubleSpinBox()
        self.sp_scale.setRange(0.85, 1.40)
        self.sp_scale.setSingleStep(0.05)
        self.sp_scale.setValue(settings.ui_scale)
        self.sp_scale.valueChanged.connect(self._emit_live)

        typo_form.addRow("UI Font Family", self.cmb_font)
        typo_form.addRow("Base Font Size (pt)", self.sp_font_size)
        typo_form.addRow("Font Weight", self.cmb_weight)
        typo_form.addRow("Monospace Font", self.cmb_mono)
        typo_form.addRow("UI Scaling", self.sp_scale)
        typo_card.body_layout().addLayout(typo_form)
        self.page_layout.addWidget(typo_card)

        # Accessibility card
        a11y_card = GlassCard("Accessibility")
        self.chk_motion = QtWidgets.QCheckBox("Reduced motion (disable transitions and KPI animations)")
        self.chk_motion.setChecked(settings.reduced_motion)
        self.chk_contrast = QtWidgets.QCheckBox("High contrast surfaces and borders")
        self.chk_contrast.setChecked(settings.high_contrast)
        self.chk_large = QtWidgets.QCheckBox("Larger text (+2pt boost)")
        self.chk_large.setChecked(settings.larger_text)
        self.chk_focus = QtWidgets.QCheckBox("Clear keyboard focus indicators")
        self.chk_focus.setChecked(settings.clear_focus_indicators)
        for chk in (self.chk_motion, self.chk_contrast, self.chk_large, self.chk_focus):
            chk.stateChanged.connect(self._emit_live)
            a11y_card.body_layout().addWidget(chk)
        self.page_layout.addWidget(a11y_card)

        # Security & API Tokens card
        sec_card = GlassCard("Security, Password & API Access Tokens")
        pw_row = QtWidgets.QHBoxLayout()
        self.ed_cur_pw = QtWidgets.QLineEdit()
        self.ed_cur_pw.setEchoMode(QtWidgets.QLineEdit.Password)
        self.ed_cur_pw.setPlaceholderText("Current password")
        self.ed_new_pw = QtWidgets.QLineEdit()
        self.ed_new_pw.setEchoMode(QtWidgets.QLineEdit.Password)
        self.ed_new_pw.setPlaceholderText("New password (min 10 chars)")
        btn_pw = QtWidgets.QPushButton("Update Password")
        btn_pw.clicked.connect(self._change_password)
        pw_row.addWidget(self.ed_cur_pw)
        pw_row.addWidget(self.ed_new_pw)
        pw_row.addWidget(btn_pw)
        sec_card.body_layout().addLayout(pw_row)

        tok_row = QtWidgets.QHBoxLayout()
        self.ed_tok_name = QtWidgets.QLineEdit()
        self.ed_tok_name.setPlaceholderText("New API token label...")
        btn_tok = QtWidgets.QPushButton("Create API Token")
        btn_tok.setObjectName("PrimaryButton")
        btn_tok.clicked.connect(self._create_token)
        tok_row.addWidget(self.ed_tok_name, 1)
        tok_row.addWidget(btn_tok)
        sec_card.body_layout().addLayout(tok_row)

        self.tbl_tokens = SortableTable(
            [("id", "ID"), ("name", "Name"), ("token_prefix", "Prefix"), ("scope", "Scope"), ("revoked", "Revoked"), ("created_at", "Created")]
        )
        self.tbl_tokens.setMaximumHeight(160)
        sec_card.body_layout().addWidget(self.tbl_tokens)
        self.page_layout.addWidget(sec_card)

    def refresh(self) -> None:
        run_async(
            self.api.list_api_tokens,
            on_success=lambda rows: self.tbl_tokens.set_rows(rows),
        )

    def _preset_selected(self) -> None:
        hx = self.cmb_preset.currentData()
        if hx:
            self.ed_hex.setText(hx)
            self._emit_live()

    def _pick_color(self) -> None:
        col = QtWidgets.QColorDialog.getColor(QtGui.QColor(self.ed_hex.text()), self, "Choose Accent Color")
        if col.isValid():
            self.ed_hex.setText(col.name().upper())
            self._emit_live()

    def _emit_live(self) -> None:
        self.settings.theme_mode = self.cmb_theme.currentText()
        self.settings.accent_color = self.ed_hex.text().strip() or "#3B82F6"
        self.settings.transparency_intensity = self.sld_trans.value()
        self.settings.interface_density = self.cmb_density.currentText()
        self.settings.font_family = self.cmb_font.currentFont().family()
        self.settings.font_size = self.sp_font_size.value()
        self.settings.font_weight = self.cmb_weight.currentText()
        self.settings.monospace_font = self.cmb_mono.currentFont().family()
        self.settings.ui_scale = round(self.sp_scale.value(), 2)
        self.settings.reduced_motion = self.chk_motion.isChecked()
        self.settings.high_contrast = self.chk_contrast.isChecked()
        self.settings.larger_text = self.chk_large.isChecked()
        self.settings.clear_focus_indicators = self.chk_focus.isChecked()
        self.settings.save()
        self.settings_updated.emit(self.settings)

    def _change_password(self) -> None:
        cur = self.ed_cur_pw.text()
        new = self.ed_new_pw.text()
        if len(new) < 10:
            self.status_message.emit("New password must be at least 10 characters.")
            return
        run_async(
            lambda: self.api.change_password(cur, new),
            on_success=lambda _r: (
                self.ed_cur_pw.clear(),
                self.ed_new_pw.clear(),
                self.status_message.emit("Password updated successfully."),
            ),
            on_error=lambda err: self.status_message.emit(f"Password change failed: {err}"),
        )

    def _create_token(self) -> None:
        name = self.ed_tok_name.text().strip()
        if not name:
            return
        run_async(
            lambda: self.api.create_api_token(name),
            on_success=lambda res: (
                self.ed_tok_name.clear(),
                QtWidgets.QMessageBox.information(
                    self,
                    "API Token Created",
                    f"Copy this token now (it will not be shown again):\n\n{res['token']}",
                ),
                self.refresh(),
            ),
            on_error=lambda err: self.status_message.emit(f"Token creation failed: {err}"),
        )
