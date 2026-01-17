import subprocess
import os
import sys
import shutil
import re
from pathlib import Path
from datetime import datetime

VENV_DIR = Path("venv")
PYTHON = sys.executable
# Remove PySide6 from here to avoid checking it at runtime which causes conflicts if GUI is running
DEPENDENCIES = ["fpdf2", "tqdm", "requests", "email-validator", "PyYAML", "matplotlib"]
BASE_DIR = Path(__file__).resolve().parent
FONT_FILE = BASE_DIR / "DejaVuSans.ttf"
FONT_URL = "https://github.com/dejavu-fonts/dejavu-fonts/raw/version_2_37/ttf/DejaVuSans.ttf"

def emit_progress(percent, message):
    """
    Emits a structured progress line for the GUI to parse.
    Format: >>> PROGRESS: <percent>|<message>
    """
    print(f">>> PROGRESS: {percent}|{message}", flush=True)

def ensure_venv_and_deps():
    if not VENV_DIR.exists():
        emit_progress(1, "Creating Python venv...")
        subprocess.check_call([PYTHON, "-m", "venv", str(VENV_DIR)])
        pip = str(VENV_DIR / "bin" / "pip")
        subprocess.check_call([pip, "install", "--upgrade", "pip"])
        for dep in DEPENDENCIES:
            subprocess.check_call([pip, "install", dep])
    else:
        emit_progress(2, "Checking dependencies...")
        pip = str(VENV_DIR / "bin" / "pip")
        for dep in DEPENDENCIES:
            mod = dep.lower().replace("-", "_")
            try:
                __import__(mod)
            except ImportError:
                subprocess.check_call([pip, "install", dep])
    if not Path(FONT_FILE).exists():
        emit_progress(3, "Downloading fonts...")
        subprocess.check_call(["wget", "-O", FONT_FILE, FONT_URL])
    if subprocess.run(["which", "ifuse"], capture_output=True).returncode != 0:
        emit_progress(4, "Installing system tools...")
        subprocess.check_call(["sudo", "apt", "install", "-y", "ifuse"])

def reinvoke_in_venv():
    if sys.prefix != str(VENV_DIR.resolve()):
        py_in_venv = VENV_DIR / "bin" / "python3"
        # print(f"🔹 Switching to venv interpreter: {py_in_venv}")
        os.execv(str(py_in_venv), [str(py_in_venv)] + sys.argv)

def step(message, pct=None):
    if pct is not None:
        emit_progress(pct, message)
    else:
        print(f"\n{'='*60}\n🔹 {message}")

def wait_for_device_trusted():
    import time
    step("Waiting for iPhone connection...", 5)
    while True:
        proc = subprocess.run(["idevice_id", "-l"], capture_output=True, text=True)
        udids = proc.stdout.strip().split("\n")
        udids = [u for u in udids if u and len(u) > 16]
        if udids:
            print(f"✅ iPhone detected! UDID(s): {udids}")
            return udids[0]
        emit_progress(5, "Waiting for device... please unlock and trust")
        time.sleep(3)

def find_latest_sysdiagnose(sys_dir=Path("sysdiagnosis")):
    patterns = ["**/sysdiagnose*.tar.gz", "**/sysdiagnose*.tgz", "**/sysdiagnose*.tar", "**/sysdiagnose*.zip"]
    candidates = []
    for pat in patterns:
        candidates.extend(sys_dir.glob(pat))
    if not candidates:
        print("❌ No sysdiagnose archive found in any subfolder.")
        return None
    latest = max(candidates, key=os.path.getctime)
    print(f"👉 Latest sysdiagnose archive: {latest}")
    return latest

def extract_sysdiagnose():
    SYS_DIR = Path("sysdiagnosis")
    SYS_DIR.mkdir(exist_ok=True)
    step("Extracting logs from device (may take time)...", 10)
    proc = subprocess.run(
        ["idevicecrashreport", "-e", "-k", str(SYS_DIR)],
        capture_output=True, text=True
    )
    if proc.returncode != 0:
        print("❌ Extraction failed:", proc.stderr)
        # Proceed anyway if we can find a local archive
        print("⚠️ Attempting to find local archive despite extraction failure...")
    
    latest = find_latest_sysdiagnose(SYS_DIR)
    if latest is None:
        print("❌ No archive found locally either. Aborting.")
        exit(1)
    return latest

def unzip_or_untar(file_path, out_dir):
    out_dir.mkdir(exist_ok=True)
    step(f"Decompressing archive: {file_path.name}", 30)
    file_str = str(file_path)
    if file_str.endswith(".zip"):
        out = subprocess.run(["unzip", "-o", file_str, "-d", str(out_dir)])
        if out.returncode != 0:
            print("❌ Failed to unzip.")
            exit(2)
    elif file_str.endswith(".tar") or file_str.endswith(".tar.gz") or file_str.endswith(".tgz") or file_str.endswith(".gz"):
        out = subprocess.run(["tar", "-xf", file_str, "-C", str(out_dir)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if out.returncode != 0:
            print("❌ Failed to untar.")
            exit(2)
    else:
        print(f"⚠️ Not an archive. Skipping extraction. Input: {file_path}")
    return out_dir

def run_scan(scan_dir):
    step(f"Running IOC Scans on extracted data...", 50)
    py_in_venv = VENV_DIR / "bin" / "python3"
    
    proc = subprocess.run([
        str(py_in_venv), "scan_indicators.py",
        "--dir", str(scan_dir),
        "--indicators", str(BASE_DIR / "indicators"),
        "--report", "results.txt",
        "--summary", "summary_report.txt"
    ])
    if proc.returncode != 0:
        print("❌ scan_indicators.py failed!")
        exit(3)
    emit_progress(80, "Scan complete. Analyzing results...")

def copy_report_to_iphone(pdf_path, start_time):
    step("Copying report to iPhone...", 95)
    mount_dir = Path.home() / "iphone_mount"
    mount_dir.mkdir(exist_ok=True)
    subprocess.run(["fusermount", "-u", str(mount_dir)], stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    result = subprocess.run(["ifuse", str(mount_dir)])
    if result.returncode != 0:
        print(f"❌ Failed to mount iPhone with ifuse. Is the device unlocked and trusted?")
        return
    books_dir = mount_dir / "Books"
    books_dir.mkdir(exist_ok=True)
    date_str = start_time.strftime("%Y%m%d_%H%M%S")
    new_name = f"{date_str}_report.pdf"
    if Path(pdf_path).exists():
        shutil.copyfile(pdf_path, books_dir / new_name)
        print(f"✅ PDF copied to iPhone Books: {books_dir / new_name}")
    else:
        print(f"⚠️ Report file not found: {pdf_path}")
    subprocess.run(["fusermount", "-u", str(mount_dir)])

# Real parser for results.txt
def parse_findings_from_results(results_path="results.txt"):
    findings = []
    if not os.path.exists(results_path):
        return findings
        
    with open(results_path, 'r', encoding='utf-8', errors='ignore') as f:
        lines = f.readlines()

    current_finding = {}
    
    # Regex for start line: [Severity] Indicator in File (line N):
    start_re = re.compile(r"^\[(\w+)\] (.+) in (.+) \(line (\d+|\?|-)\):")
    
    for line in lines:
        line = line.strip()
        if not line: continue
        
        match = start_re.match(line)
        if match:
            # Save previous if exists
            if current_finding:
                findings.append(current_finding)
            current_finding = {
                "severity": match.group(1),
                "indicator": match.group(2),
                "filepath": match.group(3),
                "line": match.group(4),
                "matched_text": "",
                "context": "",
                "remediation": "Investigate immediately."
            }
        elif line.startswith("> Matched:"):
            if current_finding:
                current_finding["matched_text"] = line.replace("> Matched:", "").strip()
        elif line.startswith("> Context:"):
            if current_finding:
                current_finding["context"] = line.replace("> Context:", "").strip()
        elif line.startswith("> Remediation:"):
            if current_finding:
                current_finding["remediation"] = line.replace("> Remediation:", "").strip()
        elif line.startswith("-----"):
            if current_finding:
                findings.append(current_finding)
                current_finding = {}
                
    if current_finding:
        findings.append(current_finding)
        
    return findings

def main():
    ensure_venv_and_deps()
    reinvoke_in_venv()

    start_time = datetime.now()
    emit_progress(0, "Initializing pipeline...")
    
    udid = wait_for_device_trusted()
    latest = extract_sysdiagnose()
    extracted = Path("extracted_sysdiag")
    unzip_or_untar(latest, extracted)
    run_scan(extracted)

    step("Generating ELITE PDF report...", 90)
    
    findings = parse_findings_from_results("results.txt")
    print(f"Parsed {len(findings)} findings from results.")
    
    # Use ELITE Report Generator
    try:
        from elite_report_generator import generate_elite_pdf_report
        # If logo exists, use it
        logo = "logo.jpeg" if os.path.exists("logo.jpeg") else None
        
        generate_elite_pdf_report(findings, "security_report.pdf", logo_path=logo, scan_path=str(latest))
    except Exception as e:
        print(f"❌ Failed to generate elite report: {e}")
        import traceback
        traceback.print_exc()

    # copy_report_to_iphone("security_report.pdf", start_time)
    
    emit_progress(100, "Pipeline finished successfully.")
    print("\n🎉 Pipeline complete. Report generated successfully.")

if __name__ == "__main__":
    main()
