"""Explicitly submitted files/links, local static inspection. Never opens URLs or executes files."""
import argparse, hashlib, ipaddress, io, json, os, re, shutil, stat, subprocess, tempfile, time, zipfile
from pathlib import Path
from urllib.parse import urlsplit

MAX_FILE = 10*1024*1024
MAX_ARCHIVE_BYTES = 64*1024*1024
MAX_MEMBERS = 1000
EXEC_SUFFIXES = {".exe",".dll",".msi",".scr",".bat",".cmd",".ps1",".vbs",".js",".apk",".jar",".sh",".com",".lnk"}
SHORTENERS = {"bit.ly","tinyurl.com","t.co","is.gd","cutt.ly","rebrand.ly"}
EXPECTED = {".pdf":{"application/pdf"},".png":{"image/png"},".jpg":{"image/jpeg"},".jpeg":{"image/jpeg"},
            ".gif":{"image/gif"},".zip":{"application/zip"},".txt":{"text/plain","inode/x-empty"}}

def sha(data): return hashlib.sha256(data).hexdigest()
def read_file(path):
    # No symlinks or non-regular files; constrain size on actual open fd.
    flags=os.O_RDONLY|os.O_NONBLOCK|getattr(os,"O_NOFOLLOW",0)
    fd=os.open(path,flags)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_size>MAX_FILE:raise ValueError("仅支持10MB以内常规文件")
        data=f.read(MAX_FILE+1)
        if len(data)>MAX_FILE:raise ValueError("文件过大")
        return data

def finding(kind,level,engine):return {"kind":kind,"level":level,"engine":engine}
def inspect_zip(data):
    findings=[]
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            entries=z.infolist()
            if len(entries)>MAX_MEMBERS or sum(x.file_size for x in entries)>MAX_ARCHIVE_BYTES:
                return [finding("archive_limits","medium","zip_metadata")],"incomplete"
            incomplete=False
            for x in entries:
                name=x.filename.replace("\\","/")
                if name.startswith("/") or re.match(r"^[A-Za-z]:",name) or ".." in name.split("/") or stat.S_ISLNK(x.external_attr>>16):
                    findings.append(finding("unsafe_archive_path","medium","zip_metadata"))
                if x.flag_bits&1:
                    findings.append(finding("encrypted_archive_member","medium","zip_metadata"));incomplete=True
                if Path(name).suffix.lower() in EXEC_SUFFIXES:
                    findings.append(finding("archive_executable_member","medium","zip_metadata"))
                if Path(name).suffix.lower() in {".zip",".7z",".rar",".tar",".gz"}:
                    findings.append(finding("nested_archive_uninspected","medium","zip_metadata"));incomplete=True
                if x.file_size>1024*1024 and x.file_size/max(x.compress_size,1)>100:
                    findings.append(finding("archive_expansion_risk","medium","zip_metadata"));incomplete=True
            # Only metadata inspected: actual member scan must use an available AV engine.
            return findings,"incomplete" if incomplete else "metadata_only"
    except (zipfile.BadZipFile,ValueError,OverflowError):
        return [finding("invalid_zip","medium","zip_metadata")],"incomplete"

def run_magic(data):
    if not shutil.which("file"):return None
    try:
        r=subprocess.run(["file","-b","--mime-type","-"],input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
        if r.returncode==0:
            mime=r.stdout.decode("ascii","replace").strip()
            return mime if re.fullmatch(r"[a-zA-Z0-9.+_-]+/[a-zA-Z0-9.+_-]+",mime) else None
    except (OSError,subprocess.TimeoutExpired):pass
    return None

def scan_clam(data):
    if not shutil.which("clamscan"):return "unavailable"
    try:
        with tempfile.TemporaryDirectory(prefix="ding-scan-") as d:
            p=Path(d)/"sample.bin";p.write_bytes(data)
            # No removal/move options and no shell. Bound time and archive expansion.
            r=subprocess.run(["clamscan","--no-summary","--max-scansize=64M","--max-filesize=10M",
                "--max-files=1000","--max-recursion=8","--alert-exceeds-max=yes",str(p)],
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60)
            if r.returncode==1:
                if b"Heuristics.Limits.Exceeded" in r.stdout:return "incomplete"
                return "detected"
            if r.returncode==0:return "no_detection"
    except (OSError,subprocess.TimeoutExpired):pass
    return "incomplete"

def scan_yara(data,rule_path=None):
    if not rule_path:return "not_configured"
    try:
        import yara_x
    except ImportError:return "unavailable"
    try:
        # Rule set must be installed/approved by operator, not supplied by message.
        rules=yara_x.compile(Path(rule_path).read_text(encoding="utf-8"))
        result=yara_x.Scanner(rules).scan(data)
        return "match" if result.matching_rules else "no_detection"
    except Exception:return "incomplete"

def scan_file(path,rules=None):
    data=read_file(path);suffix=Path(path).suffix.lower()
    f=[];engines={}
    mime=run_magic(data);engines["libmagic"]="ok" if mime else "unavailable"
    if mime and suffix in EXPECTED and mime not in EXPECTED[suffix]:
        if not(suffix==".txt" and mime.startswith("text/")):f.append(finding("extension_mismatch","medium","libmagic"))
    if suffix in EXEC_SUFFIXES or data.startswith(b"MZ") or data.startswith(b"\x7fELF"):
        f.append(finding("executable_or_script","medium","file_signature"))
    if data.startswith(b"PK\x03\x04") or suffix==".zip":
        archive,engines["zip"]=inspect_zip(data);f.extend(archive)
    elif suffix in {".rar",".7z",".tar",".gz"}:engines["archive"]="incomplete"
    engines["clamav"]=scan_clam(data)
    if engines["clamav"]=="detected":f.append(finding("antivirus_detection","high","clamav"))
    engines["yara_x"]=scan_yara(data,rules)
    if engines["yara_x"]=="match":f.append(finding("rule_match_requires_review","medium","yara_x"))
    return result(sha(data),f,engines,mime=mime)

def normalize_url(value):
    if not isinstance(value,str) or len(value)>4096 or re.search(r"[\x00-\x20\x7f\\]",value):raise ValueError("invalid URL")
    p=urlsplit(value)
    if p.scheme.lower() not in ("http","https") or not p.hostname:raise ValueError("unsupported URL")
    host=p.hostname.rstrip(".").encode("idna").decode("ascii").lower()
    if not host:raise ValueError("invalid hostname")
    port=p.port
    try:ipaddress.ip_address(host)
    except ValueError:
        if len(host)>253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",x) for x in host.split(".")):
            raise ValueError("invalid hostname")
    authority=f"[{host}]" if ":" in host else host
    if port and port!=(443 if p.scheme.lower()=="https" else 80):authority+=":"+str(port)
    # Preserve path/query for exact local matching, never transmit or log them.
    canonical=p.scheme.lower()+"://"+authority+(p.path or "/")+("?" + p.query if p.query else "")
    return p,host,canonical

def load_intel(path,max_age=86400):
    """Only an operator-approved local snapshot, no network lookup or submission."""
    raw=read_file(path);obj=json.loads(raw)
    if not isinstance(obj,dict) or not isinstance(obj.get("as_of"),(int,float)):raise ValueError("invalid snapshot")
    age=time.time()-obj["as_of"]
    if not 0<=age<=max_age:return None
    domains=set()
    for domain in obj.get("domains",[]):
        if not isinstance(domain,str) or len(domain)>253 or any(c in domain for c in "/?#@:"):raise ValueError("invalid indicator")
        domains.add(normalize_url("https://"+domain)[1])
    urls={normalize_url(x)[2] for x in obj.get("urls",[])}
    return domains,urls

def scan_url(value,feed_path=None):
    p,host,canonical=normalize_url(value)
    f=[];engines={"url_parser":"ok","threat_intel":"not_configured"}
    if p.username is not None or p.password is not None:f.append(finding("userinfo_in_url","medium","url_parser"))
    if any(part.startswith("xn--") for part in host.split(".")):f.append(finding("internationalized_domain_review","medium","url_parser"))
    if host in SHORTENERS:f.append(finding("short_link_destination_unknown","medium","url_parser"))
    try:ipaddress.ip_address(host)
    except ValueError:pass
    else:f.append(finding("ip_literal_review","medium","url_parser"))
    if feed_path:
        try:
            feed=load_intel(feed_path)
            if feed is None:engines["threat_intel"]="stale"
            else:
                engines["threat_intel"]="local_snapshot"
                domains,urls=feed
                if host in domains or canonical in urls:f.append(finding("approved_intel_exact_match","high","local_intel"))
        except (ValueError,OSError,TypeError):engines["threat_intel"]="incomplete"
    return result(sha(canonical.encode()),f,engines)

def result(fingerprint,findings,engines,**extra):
    levels={"medium":1,"high":2}
    level=max((r["level"] for r in findings),key=levels.get,default="no_detection")
    # No engine availability implies safety. Never declare safe.
    return {"sha256":fingerprint,"risk":level,"findings":findings,"engines":engines,
        "verification":"partial_static_review","created_utc":int(time.time()),**extra}

def main():
    p=argparse.ArgumentParser(description="鼎 V4.1 local threat review (explicit input only)")
    sub=p.add_subparsers(dest="kind",required=True)
    f=sub.add_parser("file");f.add_argument("path");f.add_argument("--rules")
    u=sub.add_parser("url");u.add_argument("--file",required=True,help="local text file containing a single URL");u.add_argument("--intel")
    args=p.parse_args()
    try:
        if args.kind=="file":out=scan_file(args.path,args.rules)
        else:out=scan_url(read_file(args.file).decode("utf-8").strip(),args.intel)
        print(json.dumps(out,ensure_ascii=False))
    except (OSError,ValueError,UnicodeError):
        raise SystemExit("检测未完成；检查明确提交的输入和本地配置") from None
if __name__=="__main__":main()
