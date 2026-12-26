"""Optional static QR/OCR for explicitly submitted PNG/JPEG; no URLs opened."""
import argparse, io, json, re, shutil, subprocess, tempfile
from pathlib import Path
from scanner import read_file,scan_url
from PIL import Image

def inspect_image(path,intel=None,lang="chi_sim+eng"):
    raw=read_file(path)
    with Image.open(io.BytesIO(raw)) as image:
        if image.format not in ("PNG","JPEG") or image.width*image.height>8_000_000:
            raise ValueError("仅支持大小受限的PNG/JPEG")
        image.load()
        image=image.convert("RGB")
    results=[];engines={}
    def collect(text):
        links=re.findall(r"https?://[^\s<>\x00-\x1f\"']+",text[:20000],flags=re.I)[:30]
        for link in links:
            try:results.append(scan_url(link,intel))
            except (ValueError,UnicodeError):continue
    try:
        import zxingcpp
    except ImportError:engines["zxing"]="unavailable"
    else:
        try:
            for barcode in zxingcpp.read_barcodes(image)[:30]:
                collect(barcode.text)
            engines["zxing"]="ok"
        except Exception:engines["zxing"]="incomplete"
    if lang not in ("eng","chi_sim","chi_sim+eng"):raise ValueError("invalid language")
    if not shutil.which("tesseract"):engines["ocr"]="unavailable"
    else:
        try:
            with tempfile.TemporaryDirectory() as temp:
                file=Path(temp)/"submitted.png";image.save(file)
                r=subprocess.run(["tesseract",str(file),"stdout","-l",lang,"--psm","6"],
                    capture_output=True,timeout=25)
                if r.returncode==0 and "Failed loading language" not in r.stderr.decode("utf-8","replace") and "Error opening data file" not in r.stderr.decode("utf-8","replace"):
                    collect(r.stdout.decode("utf-8"));engines["ocr"]="ok"
                else:engines["ocr"]="incomplete"
        except (OSError,subprocess.TimeoutExpired,UnicodeError):engines["ocr"]="incomplete"
    unique={r["sha256"]:r for r in results}
    return {"engines":engines,"link_reviews":list(unique.values()),"verification":"partial_static_review"}

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("path");parser.add_argument("--intel");parser.add_argument("--lang",default="chi_sim+eng")
    args=parser.parse_args()
    try:print(json.dumps(inspect_image(args.path,args.intel,args.lang),ensure_ascii=False))
    except (ValueError,OSError):raise SystemExit("检测未完成") from None
