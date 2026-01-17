#!/usr/bin/env python3

import sys
import os
import time
import threading
import subprocess
import re
import socket
from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler
from io import BytesIO

import qrcode
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QStackedWidget, QProgressBar, QTextEdit, QDialog,
    QScrollArea, QFrame, QSizePolicy, QGraphicsOpacityEffect, QMessageBox
)
from PySide6.QtCore import Qt, QTimer, QThread, Signal, QSize, QPropertyAnimation, QEasingCurve, QRect, QUrl
from PySide6.QtGui import QFont, QColor, QPalette, QPixmap, QIcon, QDesktopServices

# Import backend for initialization
try:
    from run_full_pipeline import ensure_venv_and_deps
except ImportError:
    # Fallback if run_full_pipeline.py is missing or failing to import
    def ensure_venv_and_deps():
        print("Mocking dependency check (backend not found)")
        time.sleep(2)



# =========================
# CONFIGURATION
# =========================
BASE_DIR = Path(__file__).resolve().parent
LOGO_PATH = str(BASE_DIR / "logo.jpeg")
REPORT_PATH = None

# Modern "Cyber" Dark Theme Palette
THEME = {
    "bg_dark": "#0B0F19",       # Deepest background
    "bg_panel": "#151B2E",      # Card/Panel background
    "primary": "#00F0FF",       # Cyber Cyan
    "primary_dark": "#00B8C4",  # Darker Cyan for hovers
    "danger": "#FF2A6D",        # Neon Red/Pink
    "success": "#05FFA1",       # Neon Green
    "text": "#E0E6ED",          # Main text
    "text_dim": "#94A3B8",      # Muted text
    "border": "#2D3748"         # Gentle borders
}

STYLESHEET = f"""
    QMainWindow {{
        background-color: {THEME['bg_dark']};
    }}
    QWidget {{
        font-family: 'Segoe UI', 'Roboto', sans-serif;
        color: {THEME['text']};
    }}
    /* Headings */
    QLabel.h1 {{ font-size: 32px; font-weight: bold; color: {THEME['primary']}; }}
    QLabel.h2 {{ font-size: 24px; font-weight: 600; color: {THEME['text']}; }}
    QLabel.sub {{ font-size: 14px; color: {THEME['text_dim']}; }}
    
    /* Buttons */
    QPushButton {{
        background-color: {THEME['bg_panel']};
        border: 1px solid {THEME['primary']};
        color: {THEME['primary']};
        border-radius: 8px;
        padding: 12px 24px;
        font-weight: bold;
        font-size: 14px;
    }}
    QPushButton:hover {{
        background-color: {THEME['primary']};
        color: {THEME['bg_dark']};
    }}
    QPushButton.primary {{
        background-color: {THEME['primary']};
        color: {THEME['bg_dark']};
        border: none;
    }}
    QPushButton.primary:hover {{
        background-color: {THEME['primary_dark']};
    }}
    
    /* Progress Bar */
    QProgressBar {{
        background-color: {THEME['bg_panel']};
        border-radius: 4px;
        height: 8px;
        text-align: center;
    }}
    QProgressBar::chunk {{
        background-color: {THEME['primary']};
        border-radius: 4px;
    }}
    
    /* Logs */
    QTextEdit {{
        background-color: {THEME['bg_panel']};
        border: 1px solid {THEME['border']};
        color: {THEME['text_dim']};
        font-family: 'Consolas', 'Monospace';
        font-size: 12px;
        border-radius: 6px;
        padding: 8px;
    }}
    
    /* Panels */
    QFrame.panel {{
        background-color: {THEME['bg_panel']};
        border-radius: 12px;
        border: 1px solid {THEME['border']};
    }}
    QFrame.instruction-panel {{
        background-color: {THEME['bg_panel']};
        border-radius: 12px;
        border: 1px dashed {THEME['primary']};
        padding: 15px;
    }}
"""

INSTRUCTIONS_HTML = f"""
<h2 style='color:{THEME['primary']}; margin-bottom:10px;'>How to use Ios Anti-Spyware Toolkit</h2>
<p style='font-size:14px; margin-bottom:15px;'>Follow these steps to perform a complete forensic scan of an iOS device:</p>

<table cellpadding='5' cellspacing='0' width='100%'>
    <tr>
        <td width='30' valign='top'><b style='color:{THEME['primary']}; font-size:16px;'>1</b></td>
        <td><b>Prepare Device</b><br><span style='color:{THEME['text_dim']};'>Ensure your iPhone is powered on and unlocked.</span></td>
    </tr>
    <tr>
        <td width='30' valign='top'><b style='color:{THEME['primary']}; font-size:16px;'>2</b></td>
        <td><b>Connect</b><br><span style='color:{THEME['text_dim']};'>Connect the device to this workstation via USB Lightning/C cable.</span></td>
    </tr>
    <tr>
        <td width='30' valign='top'><b style='color:{THEME['primary']}; font-size:16px;'>3</b></td>
        <td><b>Trust Computer</b><br><span style='color:{THEME['text_dim']};'>If prompted on the iPhone, tap <b>"Trust"</b> and enter your passcode immediately.</span></td>
    </tr>
    <tr>
        <td width='30' valign='top'><b style='color:{THEME['primary']}; font-size:16px;'>4</b></td>
        <td><b>Scan</b><br><span style='color:{THEME['text_dim']};'>Click "INITIATE SCAN" in this toolkit. The system will automatically acquire logs, extract evidence, and scan for indicators.</span></td>
    </tr>
</table>

<h3 style='color:{THEME['text']}; margin-top:20px;'>Troubleshooting</h3>
<p style='color:{THEME['text_dim']}; font-size:12px;'>
If the scan hangs on "Waiting for device":<br>
- Reconnect the USB cable.<br>
- Manually trigger Sysdiagnose: Hold <b>Vol Up + Vol Down + Power</b> for 0.2s.
</p>
"""

# =========================
# UTILS
# =========================
def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except:
        return "127.0.0.1"
    finally:
        s.close()

class ReportHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        global REPORT_PATH
        if self.path != "/report" or not REPORT_PATH:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/pdf")
        self.send_header("Content-Disposition", "attachment; filename=DeepCytes_Report.pdf")
        self.end_headers()
        with open(REPORT_PATH, "rb") as f:
            self.wfile.write(f.read())

def start_http_server():
    try:
        server = HTTPServer(("0.0.0.0", 8080), ReportHandler)
        server.serve_forever()
    except OSError:
        pass # Port likely busy

# =========================
# THREADING
# =========================
class InitThread(QThread):
    """Runs dependency checks on startup."""
    finished_ok = Signal()
    failed = Signal(str)

    def run(self):
        try:
            # Run the actual dependency check imported from backend
            ensure_venv_and_deps()
            self.finished_ok.emit()
        except Exception as e:
            self.failed.emit(str(e))

class PipelineThread(QThread):
    progress = Signal(int, str)
    completed = Signal(dict)
    failed = Signal(str)
    log_line = Signal(str)

    def run(self):
        try:
            # Use relative path from this script
            pipeline_script = Path(__file__).resolve().parent / "run_full_pipeline.py"
            if not pipeline_script.exists():
                raise FileNotFoundError(f"Pipeline script not found at {pipeline_script}")

            venv_py = Path("venv") / "bin" / "python3"
            python_exe = str(venv_py) if venv_py.exists() else sys.executable

            cmd = [python_exe, "-u", str(pipeline_script)]
            process = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1, universal_newlines=True
            )

            prog_pattern = re.compile(r">>> PROGRESS:\s*(\d+)\|(.+)")

            risk_level = "UNKNOWN"
            report_path = ""

            for line in process.stdout:
                line = line.strip()
                if not line: continue
                # Always print full logs to terminal
                print(line, flush=True)
                
                match = prog_pattern.search(line)
                if match:
                    pct = int(match.group(1))
                    msg = match.group(2)
                    self.progress.emit(pct, msg)
                else:
                    self.log_line.emit(line)

            process.wait()
            if process.returncode != 0:
                raise Exception(f"Pipeline failed with exit code {process.returncode}")

            candidates = list(Path('.').glob('*report*.pdf'))
            if candidates:
                report_path = str(max(candidates, key=lambda p: p.stat().st_ctime))
            else:
                report_path = str(Path('/tmp/deepcytes_error_report.pdf'))

            summary_file = Path('summary_report.txt')
            if summary_file.exists():
                txt = summary_file.read_text(errors='ignore')
                if "CRITICAL" in txt: risk_level = "CRITICAL"
                elif "HIGH" in txt: risk_level = "HIGH"
                elif "MEDIUM" in txt: risk_level = "MEDIUM"
                else: risk_level = "LOW"
            
            self.progress.emit(100, "Done")
            self.completed.emit({"risk_level": risk_level, "report": report_path})

        except Exception as e:
            self.failed.emit(str(e))



# =========================
# WIDGETS
# =========================
class InstructionDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("DeepCytes Help")
        self.resize(600, 500)
        self.setStyleSheet(f"background-color: {THEME['bg_dark']}; color: {THEME['text']};")
        
        layout = QVBoxLayout(self)
        layout.setContentsMargins(30, 30, 30, 30)
        
        # Header with Logo
        header = QHBoxLayout()
        logo_mini = QLabel()
        if os.path.exists(LOGO_PATH):
            pix = QPixmap(LOGO_PATH)
            logo_mini.setPixmap(pix.scaled(150, 50, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        header.addWidget(logo_mini)
        header.addStretch()
        
        # Content Scroll
        content = QLabel(INSTRUCTIONS_HTML)
        content.setStyleSheet("color: #E0E6ED;")
        content.setWordWrap(True)
        content.setTextFormat(Qt.RichText)
        content.setAlignment(Qt.AlignTop)
        
        scroll = QScrollArea()
        scroll.setWidget(content)
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("border:none;")
        
        btn = QPushButton("Close Guide")
        btn.clicked.connect(self.accept)
        btn.setFixedSize(120, 40)
        
        layout.addLayout(header)
        layout.addSpacing(20)
        layout.addWidget(scroll)
        layout.addSpacing(20)
        layout.addWidget(btn, alignment=Qt.AlignRight)

class BaseScreen(QWidget):
    def __init__(self, show_header=True):
        super().__init__()
        self.main_layout = QVBoxLayout(self)
        self.main_layout.setContentsMargins(40, 30, 40, 30)
        self.main_layout.setSpacing(20)
        
        if show_header:
            self.add_header()

    def add_header(self):
        header_layout = QHBoxLayout()
        logo_mini = QLabel()
        if os.path.exists(LOGO_PATH):
            pix = QPixmap(LOGO_PATH)
            logo_mini.setPixmap(pix.scaled(180, 60, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        
        brand = QLabel(" DEEPCYTES")
        brand.setStyleSheet(f"color: {THEME['text']}; font-weight: bold; font-size: 16px; letter-spacing: 2px;")
        
        header_layout.addWidget(logo_mini)
        header_layout.addWidget(brand)
        header_layout.addStretch()
        
        self.main_layout.addLayout(header_layout)

class BootScreen(QWidget):
    finished = Signal()
    
    def __init__(self):
        super().__init__()
        self.setStyleSheet(f"background-color: {THEME['bg_dark']};")
        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignCenter)
        
        self.logo = QLabel()
        if os.path.exists(LOGO_PATH):
            pix = QPixmap(LOGO_PATH)
            self.logo.setPixmap(pix.scaled(450, 200, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        self.logo.setAlignment(Qt.AlignCenter)
        
        self.opacity_effect = QGraphicsOpacityEffect(self.logo)
        self.logo.setGraphicsEffect(self.opacity_effect)
        self.opacity_effect.setOpacity(0)
        
        self.loading_text = QLabel("INITIALIZING MODULES...")
        self.loading_text.setStyleSheet(f"color: {THEME['primary']}; font-family: monospace; letter-spacing: 3px;")
        self.loading_text.setAlignment(Qt.AlignCenter)
        self.loading_text.setVisible(False)
        
        layout.addWidget(self.logo)
        layout.addSpacing(40)
        layout.addWidget(self.loading_text)

        # Initialization Worker
        self.init_worker = InitThread()
        self.init_worker.finished_ok.connect(self.on_init_complete)
        self.init_worker.failed.connect(self.on_init_failed)
        
    def start_animation(self):
        self.anim = QPropertyAnimation(self.opacity_effect, b"opacity")
        self.anim.setDuration(1200)
        self.anim.setStartValue(0)
        self.anim.setEndValue(1)
        self.anim.setEasingCurve(QEasingCurve.InOutQuad)
        self.anim.finished.connect(self.on_fade_finished)
        self.anim.start()

    def on_fade_finished(self):
        self.loading_text.setVisible(True)
        self.loading_text.setText("CHECKING DEPENDENCIES...")
        # Start real work
        self.init_worker.start()
    
    def on_init_complete(self):
        self.loading_text.setText("SYSTEM READY.")
        QTimer.singleShot(800, self.finished.emit)

    def on_init_failed(self, msg):
        self.loading_text.setText(f"ERROR: {msg}")
        self.loading_text.setStyleSheet(f"color: {THEME['danger']}; font-family: monospace; letter-spacing: 1px;")
        # Continue anyway after delay? Or halt? For robust GUI, let's wait a bit then proceed or showing error button.
        # Here we proceed after 3s so user can at least see logs
        QTimer.singleShot(3000, self.finished.emit)

class WelcomeScreen(BaseScreen):
    start_clicked = Signal()
    
    def __init__(self):
        super().__init__(show_header=True)
        
        top_bar = QHBoxLayout()
        top_bar.addStretch()
        help_btn = QPushButton("Instructions")
        help_btn.setFixedSize(160, 40)
        help_btn.clicked.connect(self.show_help)
        top_bar.addWidget(help_btn)
        self.main_layout.addLayout(top_bar)
        
        center_layout = QVBoxLayout()
        center_layout.setSpacing(15)
        
        title = QLabel("DEVICE FORENSICS")
        title.setProperty("class", "h1")
        title.setAlignment(Qt.AlignCenter)
        
        sub = QLabel("Automated iOS Anti-Spyware Toolkit")
        sub.setProperty("class", "sub")
        sub.setAlignment(Qt.AlignCenter)
        
        self.start_btn = QPushButton("  INITIATE SCAN  ")
        self.start_btn.setProperty("class", "primary")
        self.start_btn.setFixedSize(260, 60)
        self.start_btn.clicked.connect(self.start_clicked.emit)
        
        center_layout.addStretch()
        center_layout.addWidget(title)
        center_layout.addWidget(sub)
        center_layout.addSpacing(50)
        center_layout.addWidget(self.start_btn, alignment=Qt.AlignCenter)
        center_layout.addStretch()
        
        self.main_layout.addLayout(center_layout)
        
    def show_help(self):
        dlg = InstructionDialog(self)
        dlg.exec()

class ScanningScreen(BaseScreen):
    def __init__(self):
        super().__init__(show_header=True)
        
        self.status_label = QLabel("Waiting for device...")
        self.status_label.setProperty("class", "h1")
        self.status_label.setAlignment(Qt.AlignCenter)
        
        self.bar = QProgressBar()
        self.bar.setFixedHeight(12)
        self.bar.setTextVisible(False)
        
        self.pct_label = QLabel("0%")
        self.pct_label.setStyleSheet(f"color: {THEME['primary']}; font-weight: bold; font-size: 18px;")
        self.pct_label.setAlignment(Qt.AlignCenter)
        
        self.info_stack = QStackedWidget()
        
        self.page_instr = QFrame()
        self.page_instr.setProperty("class", "instruction-panel")
        layout_instr = QVBoxLayout(self.page_instr)
        lbl_i = QLabel("<b>Device Not Detected / Waiting</b>")
        lbl_i.setStyleSheet(f"font-size: 16px; color: {THEME['primary']};")
        lbl_steps = QLabel(
            "1. Unlock your iPhone.\n"
            "2. Connect via USB.\n"
            "3. If prompted, tap <b>'Trust'</b> and enter passcode.\n\n"
            "<i>Note: If sysdiagnose extraction doesn't start automatically, trigger it manually:</i>\n"
            "Press <b>Vol Up + Vol Down + Power</b> simultaneously for 200ms."
        )
        lbl_steps.setWordWrap(True)
        layout_instr.addWidget(lbl_i)
        layout_instr.addSpacing(10)
        layout_instr.addWidget(lbl_steps)
        layout_instr.addStretch()
        
        self.page_log = QWidget()
        layout_log = QVBoxLayout(self.page_log)
        layout_log.setContentsMargins(0,0,0,0)
        lbl_l = QLabel("Pipeline Activity Log:")
        self.log_area = QTextEdit()
        self.log_area.setReadOnly(True)
        layout_log.addWidget(lbl_l)
        layout_log.addWidget(self.log_area)
        
        self.info_stack.addWidget(self.page_instr)
        self.info_stack.addWidget(self.page_log)
        
        self.main_layout.addStretch()
        self.main_layout.addWidget(self.status_label)
        self.main_layout.addWidget(self.pct_label)
        self.main_layout.addWidget(self.bar)
        self.main_layout.addSpacing(30)
        self.main_layout.addWidget(self.info_stack)
        self.main_layout.setStretchFactor(self.info_stack, 2)
        self.main_layout.addStretch()
        
    def update_status(self, pct, msg):
        self.bar.setValue(pct)
        self.pct_label.setText(f"{pct}%")
        self.status_label.setText(msg)
        
        is_waiting = (pct < 10 and "Wait" in msg)
        if is_waiting:
            self.info_stack.setCurrentWidget(self.page_instr)
        else:
            self.info_stack.setCurrentWidget(self.page_log)
        
    def append_log(self, text):
        # Filter: Only show "friendly" status messages in GUI
        # Keep technical logs in terminal only
        friendly_markers = ["✅", "❌", "🔹", "Waiting", "SUCCESS", "FAIL", "ERROR", "[*]", "[+]"]
        if not any(marker in text for marker in friendly_markers):
            return

        import html
        escaped_text = html.escape(text)
        
        if "[+]" in text or "SUCCESS" in text or "✅" in text:
            color = THEME['success']
        elif "[-]" in text or "ERROR" in text or "❌" in text or "FAIL" in text:
            color = THEME['danger']
        elif "[*]" in text or "INFO" in text or "Waiting" in text or "🔹" in text:
            color = THEME['primary']
        else:
            color = THEME['text_dim']
            
        formatted = f'<span style="color:{color};">{escaped_text}</span>'
        self.log_area.append(formatted)
        
        sb = self.log_area.verticalScrollBar()
        sb.setValue(sb.maximum())
    
    def reset(self):
        self.bar.setValue(0)
        self.pct_label.setText("0%")
        self.log_area.clear()
        self.status_label.setText("Initializing...")
        self.info_stack.setCurrentWidget(self.page_instr)

class ResultsScreen(BaseScreen):
    restart_clicked = Signal()
    
    def __init__(self):
        super().__init__(show_header=True)
        
        self.main_layout.setAlignment(Qt.AlignCenter)
        
        self.title = QLabel("Scan Complete")
        self.title.setProperty("class", "h1")
        self.title.setAlignment(Qt.AlignCenter)
        
        # Main Layout
        main_content = QHBoxLayout()
        
        # --- Results Card ---
        card = QFrame()
        card.setProperty("class", "panel")
        card.setFixedSize(500, 500)  # Increased height for options
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(40,40,40,40)
        
        self.risk_lbl = QLabel("THREAT LEVEL ASSESSMENT")
        self.risk_lbl.setAlignment(Qt.AlignCenter)
        self.risk_lbl.setFont(QFont("Segoe UI", 12))
        self.risk_lbl.setStyleSheet(f"color:{THEME['text_dim']}; letter-spacing: 2px;")
        
        self.verdict_lbl = QLabel("UNKNOWN")
        self.verdict_lbl.setAlignment(Qt.AlignCenter)
        self.verdict_lbl.setFont(QFont("Segoe UI", 56, QFont.Bold))
        
        # Options Container
        options_layout = QHBoxLayout()
        options_layout.setSpacing(15)
        
        self.view_btn = QPushButton("📄 View PDF")
        self.view_btn.setFixedSize(140, 45)
        self.view_btn.clicked.connect(self.open_pdf)
        self.view_btn.setStyleSheet(f"""
            QPushButton {{
                background: {THEME['bg_dark']};
                border: 1px solid {THEME['primary']};
                color: {THEME['primary']};
            }}
            QPushButton:hover {{
                background: {THEME['primary']};
                color: {THEME['bg_dark']};
            }}
        """)
        
        self.qr_btn = QPushButton("📱 Generate QR")
        self.qr_btn.setFixedSize(140, 45)
        self.qr_btn.clicked.connect(self.toggle_qr)
        self.qr_btn.setStyleSheet(f"""
            QPushButton {{
                background: {THEME['bg_dark']};
                border: 1px solid {THEME['text']};
                color: {THEME['text']};
            }}
            QPushButton:hover {{
                background: {THEME['text']};
                color: {THEME['bg_dark']};
            }}
        """)
        
        options_layout.addWidget(self.view_btn)
        options_layout.addWidget(self.qr_btn)
        
        # Hidden QR Content
        self.qr_container = QWidget()
        self.qr_container.setVisible(False)
        qr_layout = QVBoxLayout(self.qr_container)
        qr_layout.setContentsMargins(0, 10, 0, 0)
        
        self.qr_lbl = QLabel()
        self.qr_lbl.setFixedSize(160, 160)
        self.qr_lbl.setStyleSheet("background: white; border-radius: 4px;")
        self.qr_lbl.setAlignment(Qt.AlignCenter)
        
        self.dl_info = QLabel("Scan to download to device")
        self.dl_info.setAlignment(Qt.AlignCenter)
        self.dl_info.setStyleSheet(f"color: {THEME['text_dim']}; font-size: 13px;")
        
        qr_layout.addWidget(self.qr_lbl, alignment=Qt.AlignCenter)
        qr_layout.addWidget(self.dl_info, alignment=Qt.AlignCenter)
        
        card_layout.addWidget(self.risk_lbl)
        card_layout.addWidget(self.verdict_lbl)
        card_layout.addSpacing(20)
        card_layout.addLayout(options_layout)
        card_layout.addWidget(self.qr_container)
        card_layout.addStretch()
        
        main_content.addStretch()
        main_content.addWidget(card)
        main_content.addStretch()
        
        self.again_btn = QPushButton("  START NEW SCAN  ")
        self.again_btn.setFixedSize(220, 50)
        self.again_btn.clicked.connect(self.restart_clicked.emit)
        
        self.main_layout.addStretch()
        self.main_layout.addWidget(self.title, alignment=Qt.AlignCenter)
        self.main_layout.addSpacing(10)
        self.main_layout.addLayout(main_content)
        self.main_layout.addSpacing(20)
        self.main_layout.addWidget(self.again_btn, alignment=Qt.AlignCenter)
        self.main_layout.addStretch()
        
    def load_data(self, data):
        self.scan_data = data
        level = data.get("risk_level", "UNKNOWN")
        self.verdict_lbl.setText(level)
        
        if level == "CRITICAL": color = THEME['danger']
        elif level == "HIGH": color = "#FF6B6B"
        elif level == "MEDIUM": color = "#FCA311"
        else: color = THEME['success']
        
        self.verdict_lbl.setStyleSheet(f"color: {color}; font-size: 56px; font-weight: bold;")
        global REPORT_PATH
        REPORT_PATH = data.get("report")
        
        # Reset QR state
        self.qr_container.setVisible(False)
        self.qr_generated = False
        
    def open_pdf(self):
        if hasattr(self, 'scan_data') and self.scan_data.get("report"):
            path = self.scan_data.get("report")
            QDesktopServices.openUrl(QUrl.fromLocalFile(path))
        else:
            QMessageBox.warning(self, "Error", "Report file not found.")
            
    def toggle_qr(self):
        if self.qr_container.isVisible():
            self.qr_container.setVisible(False)
            self.qr_btn.setText("📱 Generate QR")
            return
            
        self.qr_container.setVisible(True)
        self.qr_btn.setText("📱 Hide QR")
        
        if not getattr(self, 'qr_generated', False):
            url = f"http://{get_local_ip()}:8080/report"
            qr = qrcode.make(url)
            buf = BytesIO()
            qr.save(buf)
            pix = QPixmap()
            pix.loadFromData(buf.getvalue())
            self.qr_lbl.setPixmap(pix.scaled(160, 160))
            self.qr_generated = True
        




class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("DeepCytes Forensic Appliance")
        self.resize(1280, 800)
        self.setStyleSheet(STYLESHEET)
        
        self.stack = QStackedWidget()
        self.setCentralWidget(self.stack)
        
        self.boot_screen = BootScreen()
        self.welcome_screen = WelcomeScreen()
        self.scan_screen = ScanningScreen()
        self.results_screen = ResultsScreen()
        
        self.stack.addWidget(self.boot_screen)
        self.stack.addWidget(self.welcome_screen)
        self.stack.addWidget(self.scan_screen)
        self.stack.addWidget(self.results_screen)
        
        self.boot_screen.finished.connect(self.go_welcome)
        self.welcome_screen.start_clicked.connect(self.start_pipeline)
        self.results_screen.restart_clicked.connect(self.go_welcome)
        
        QTimer.singleShot(200, self.boot_screen.start_animation)
        
    def go_welcome(self):
        self.stack.setCurrentWidget(self.welcome_screen)
        
    def start_pipeline(self):
        self.stack.setCurrentWidget(self.scan_screen)
        self.scan_screen.reset()
        
        self.worker = PipelineThread()
        self.worker.progress.connect(self.scan_screen.update_status)
        self.worker.log_line.connect(self.scan_screen.append_log)
        self.worker.completed.connect(self.pipeline_done)
        self.worker.failed.connect(self.pipeline_fail)
        self.worker.start()
        
    def pipeline_done(self, data):
        self.results_screen.load_data(data)
        self.stack.setCurrentWidget(self.results_screen)
        
    def pipeline_fail(self, msg):
        self.scan_screen.log_area.append(f"\nCRITICAL ERROR: {msg}")
        self.scan_screen.status_label.setText("SCAN FAILED")
        self.scan_screen.bar.setStyleSheet(f"QProgressBar::chunk {{ background: {THEME['danger']}; }}")

    def closeEvent(self, event):
        # Graceful thread cleanup without unsafe terminate()
        if hasattr(self, 'worker') and self.worker.isRunning():
            self.worker.wait(500)
        
        if hasattr(self.boot_screen, 'init_worker') and self.boot_screen.init_worker.isRunning():
            self.boot_screen.init_worker.wait(500)
            

            
        event.accept()

if __name__ == "__main__":
    t = threading.Thread(target=start_http_server, daemon=True)
    t.start()
    
    app = QApplication(sys.argv)
    font = QFont("Segoe UI", 10)
    font.setStyleStrategy(QFont.PreferAntialias)
    app.setFont(font)
    
    win = MainWindow()
    win.show()
    sys.exit(app.exec())
