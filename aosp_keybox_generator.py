#!/usr/bin/env python3
"""
AOSP-format Keybox Generator (TEE & StrongBox, 3-cert CA chains)
Generates self-signed AOSP-compatible keybox.xml (O=TEE) and
keybox_strongbox.xml (O=StrongBox) for local/non-Google attestation use
with OhMyKeymint, TrickyStore/TrickyStoreOSS, and TEESimulator.
"""

import os
import re
import sys
import shutil
import subprocess
import traceback
from random import choice
from datetime import datetime, timezone
from typing import List, Tuple

try:
    os.chdir(os.path.abspath(os.path.dirname(__file__)))
except Exception:
    pass

try:
    from lxml import etree
    LXML_AVAILABLE = True
except ImportError:
    LXML_AVAILABLE = False

EXIT_SUCCESS = 0
EXIT_FAILURE = 1

CHARSET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
CHAIN_LENGTH = 3
MAX_KEYBOX_XML_BYTES = 64 * 1024

# Strict nesting: Root (20y) >= Intermediate (15y) >= Signing CA (10y)
ROOT_DAYS = 7300
INT_DAYS = 5475
SIGN_DAYS = 3650

KEYBOX_TEMPLATE = """<?xml version="1.0"?>
<AndroidAttestation>
<NumberOfKeyboxes>1</NumberOfKeyboxes>
<Keybox DeviceID="{device_id}">
<Key algorithm="ecdsa">
<PrivateKey format="pem">
{ec_priv}
</PrivateKey>
<CertificateChain>
<NumberOfCertificates>{count}</NumberOfCertificates>
{ec_chain}
</CertificateChain>
</Key>
<Key algorithm="rsa">
<PrivateKey format="pem">
{rsa_priv}
</PrivateKey>
<CertificateChain>
<NumberOfCertificates>{count}</NumberOfCertificates>
{rsa_chain}
</CertificateChain>
</Key>
</Keybox>
</AndroidAttestation>
"""

EDITIONS: List[Tuple[str, str, str]] = [
    ("tee", "TEE", "keybox.xml"),
    ("strongbox", "StrongBox", "keybox_strongbox.xml"),
]

LOG_FILE = None
LOG_BUFFER: List[str] = []


def log(message: str, level: str = "INFO", console: bool = True) -> None:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    entry = f"[{timestamp}] [{level}] {message}"
    if console:
        print(f"[{level}] {message}")
    if LOG_FILE and not LOG_FILE.closed:
        try:
            LOG_FILE.write(entry + "\n")
            LOG_FILE.flush()
        except Exception:
            pass
    else:
        LOG_BUFFER.append(entry)


def log_exception(e: Exception, context: str = "") -> None:
    msg = f"Exception in {context}: {e}" if context else f"Exception: {e}"
    log(msg, level="ERROR")
    if LOG_FILE and not LOG_FILE.closed:
        try:
            LOG_FILE.write("\n--- Full Traceback ---\n")
            traceback.print_exc(file=LOG_FILE)
            LOG_FILE.write("--- End Traceback ---\n\n")
            LOG_FILE.flush()
        except Exception:
            pass


def init_logging(log_path: str) -> None:
    global LOG_FILE
    LOG_FILE = open(log_path, "w", encoding="utf-8")
    for msg in LOG_BUFFER:
        LOG_FILE.write(msg + "\n")
    LOG_BUFFER.clear()
    log(f"Log file initialized: {os.path.abspath(log_path)}")


def close_logging() -> None:
    global LOG_FILE
    if LOG_FILE and not LOG_FILE.closed:
        try:
            log("Log file closed", console=False)
            LOG_FILE.close()
        except Exception:
            pass


def run_cmd(args: List[str], capture: bool = False) -> subprocess.CompletedProcess:
    log(f"Executing: {' '.join(args)}", console=False)
    res = subprocess.run(
        args,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        log(f"Command failed ({res.returncode}): {' '.join(args)}", level="ERROR")
        if res.stderr.strip():
            log(f"stderr: {res.stderr.strip()}", level="ERROR")
        if res.stdout.strip():
            log(f"stdout: {res.stdout.strip()}", level="ERROR")
    elif not capture:
        log("Command succeeded", console=False)
    return res


def read_text(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read().strip()


def write_text(path: str, content: str) -> None:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def format_chain_xml(certs: List[str]) -> str:
    return "\n".join(
        f'<Certificate format="pem">\n{c}\n</Certificate>' for c in certs
    )


def generate_ec_key(out_path: str) -> bool:
    """Generate NIST P-256 private key in pure SEC1 format (no EC PARAMETERS)."""
    res = run_cmd([
        "openssl", "ecparam", "-name", "prime256v1",
        "-genkey", "-noout", "-out", out_path,
    ])
    if res.returncode != 0:
        return False
    pem = read_text(out_path)
    if "BEGIN EC PARAMETERS" in pem or "-----BEGIN EC PRIVATE KEY-----" not in pem:
        log(f"Unexpected EC PEM format in {out_path}", level="ERROR")
        return False
    return True


def generate_rsa_pkcs1_key(out_path: str, bits: int = 2048) -> bool:
    """Generate RSA private key in PKCS#1 format (OpenSSL 1.1.1 & 3.x compatible)."""
    raw_path = out_path + ".raw"
    res = run_cmd(["openssl", "genrsa", "-out", raw_path, str(bits)])
    if res.returncode != 0:
        return False
    try:
        raw_pem = read_text(raw_path)
        if "-----BEGIN RSA PRIVATE KEY-----" in raw_pem:
            shutil.copyfile(raw_path, out_path)
        else:
            conv = run_cmd([
                "openssl", "rsa", "-in", raw_path,
                "-traditional", "-out", out_path,
            ])
            if conv.returncode != 0:
                return False
    finally:
        if os.path.exists(raw_path):
            os.remove(raw_path)

    pem = read_text(out_path)
    if "-----BEGIN RSA PRIVATE KEY-----" not in pem or "-----BEGIN PRIVATE KEY-----" in pem:
        log(f"Unexpected RSA PEM format in {out_path} (expected PKCS#1)", level="ERROR")
        return False
    return True


def verify_key_matches_cert(priv_key_path: str, cert_path: str) -> bool:
    pub_from_key = run_cmd(["openssl", "pkey", "-in", priv_key_path, "-pubout"], capture=True)
    pub_from_cert = run_cmd(["openssl", "x509", "-in", cert_path, "-pubkey", "-noout"], capture=True)
    if pub_from_key.returncode != 0 or pub_from_cert.returncode != 0:
        return False
    matched = pub_from_key.stdout.strip() == pub_from_cert.stdout.strip()
    if not matched:
        log(f"Public key mismatch: {priv_key_path} vs {cert_path}", level="ERROR")
    return matched


def verify_cert_chain(root_crt: str, int_crt: str, sign_crt: str, expected_org: str) -> bool:
    # Verify X.509 signature chain, CA:TRUE, keyCertSign, pathlen, and validity dates
    ver = run_cmd([
        "openssl", "verify",
        "-CAfile", root_crt,
        "-untrusted", int_crt,
        sign_crt,
    ], capture=True)
    if ver.returncode != 0 or ": OK" not in ver.stdout:
        log(f"Chain verification failed for {sign_crt}: {ver.stdout.strip()}", level="ERROR")
        return False

    # Verify Subject carries exact O=<expected_org>
    subj = run_cmd([
        "openssl", "x509", "-in", sign_crt,
        "-noout", "-subject", "-nameopt", "RFC2253",
    ], capture=True)
    if subj.returncode != 0:
        return False
    subj_line = subj.stdout.strip()
    if not re.search(rf"(?:^|[,/])O={re.escape(expected_org)}(?:[,/]|$)", subj_line):
        log(f"Expected O={expected_org} not found in {subj_line}", level="ERROR")
        return False

    # Verify CA:TRUE and keyCertSign are present and KeyDescription OID is absent
    txt = run_cmd(["openssl", "x509", "-in", sign_crt, "-noout", "-text"], capture=True)
    if txt.returncode != 0:
        return False
    body = txt.stdout
    if "CA:TRUE" not in body or "Certificate Sign" not in body:
        log(f"Signing CA cert {sign_crt} missing CA:TRUE or keyCertSign", level="ERROR")
        return False
    if "1.3.6.1.4.1.11129.2.1.17" in body:
        log(f"Signing CA cert {sign_crt} must not contain KeyDescription OID", level="ERROR")
        return False

    log(f"Verified 3-cert CA chain & O={expected_org}: {os.path.basename(sign_crt)}", level="OK")
    return True


def generate_algo_chain(
    algo: str,
    org_label: str,
    out_dir: str,
    cnf_path: str,
) -> Tuple[bool, str, List[str]]:
    """Generate Root -> Intermediate -> Signing CA chain for EC or RSA."""
    prefix = algo.lower()
    algo_upper = algo.upper()

    root_subj = f"/C=US/O=Android Open Source Project/CN=AOSP Test Attestation Root {algo_upper}"
    int_subj = f"/C=US/O=Android Open Source Project/CN=AOSP Test OEM Attestation CA {algo_upper}"
    sign_subj = f"/C=US/O={org_label}/CN=AOSP Test Attestation Key {algo_upper}"

    root_key = os.path.join(out_dir, f"{prefix}_root.key")
    root_crt = os.path.join(out_dir, f"{prefix}Cert_3.pem")
    root_srl = os.path.join(out_dir, f"{prefix}_root.srl")

    int_key = os.path.join(out_dir, f"{prefix}_int.key")
    int_csr = os.path.join(out_dir, f"{prefix}_int.csr")
    int_crt = os.path.join(out_dir, f"{prefix}Cert_2.pem")
    int_srl = os.path.join(out_dir, f"{prefix}_int.srl")

    sign_key = os.path.join(out_dir, f"{prefix}PrivateKey.pem")
    sign_csr = os.path.join(out_dir, f"{prefix}_sign.csr")
    sign_crt = os.path.join(out_dir, f"{prefix}Cert_1.pem")

    keygen = generate_ec_key if prefix == "ec" else generate_rsa_pkcs1_key

    # 1. Root CA (20y, CA:TRUE)
    if not keygen(root_key):
        return False, "", []
    if run_cmd([
        "openssl", "req", "-new", "-x509", "-sha256",
        "-key", root_key, "-out", root_crt,
        "-days", str(ROOT_DAYS), "-subj", root_subj,
        "-config", cnf_path, "-extensions", "v3_root",
    ]).returncode != 0:
        return False, "", []

    # 2. Intermediate CA (15y, CA:TRUE, pathlen:1)
    if not keygen(int_key):
        return False, "", []
    if run_cmd([
        "openssl", "req", "-new", "-sha256",
        "-key", int_key, "-out", int_csr,
        "-subj", int_subj, "-config", cnf_path,
    ]).returncode != 0:
        return False, "", []
    if run_cmd([
        "openssl", "x509", "-req", "-sha256",
        "-in", int_csr, "-CA", root_crt, "-CAkey", root_key,
        "-CAcreateserial", "-CAserial", root_srl,
        "-out", int_crt, "-days", str(INT_DAYS),
        "-extfile", cnf_path, "-extensions", "v3_intermediate",
    ]).returncode != 0:
        return False, "", []

    # 3. Attestation Signing CA (10y, CA:TRUE, pathlen:0, O=TEE or O=StrongBox)
    if not keygen(sign_key):
        return False, "", []
    if run_cmd([
        "openssl", "req", "-new", "-sha256",
        "-key", sign_key, "-out", sign_csr,
        "-subj", sign_subj, "-config", cnf_path,
    ]).returncode != 0:
        return False, "", []
    if run_cmd([
        "openssl", "x509", "-req", "-sha256",
        "-in", sign_csr, "-CA", int_crt, "-CAkey", int_key,
        "-CAcreateserial", "-CAserial", int_srl,
        "-out", sign_crt, "-days", str(SIGN_DAYS),
        "-extfile", cnf_path, "-extensions", "v3_signing_ca",
    ]).returncode != 0:
        return False, "", []

    if not verify_key_matches_cert(sign_key, sign_crt):
        return False, "", []
    if not verify_cert_chain(root_crt, int_crt, sign_crt, org_label):
        return False, "", []

    return True, sign_key, [sign_crt, int_crt, root_crt]


def validate_keybox_xml(xml_content: str, expected_count: int) -> bool:
    raw_bytes = xml_content.encode("utf-8")
    if len(raw_bytes) > MAX_KEYBOX_XML_BYTES:
        log(f"Keybox XML exceeds {MAX_KEYBOX_XML_BYTES} bytes: {len(raw_bytes)}", level="ERROR")
        return False

    if LXML_AVAILABLE:
        try:
            root = etree.fromstring(raw_bytes)
        except etree.XMLSyntaxError as e:
            log(f"XML syntax error: {e}", level="ERROR")
            return False

        num_kb = root.findtext("NumberOfKeyboxes")
        if num_kb is None or num_kb.strip() != "1":
            log(f"Expected NumberOfKeyboxes=1, got {num_kb!r}", level="ERROR")
            return False

        keys = root.findall(".//Key")
        algos = {k.get("algorithm") for k in keys}
        if not {"ecdsa", "rsa"}.issubset(algos):
            log(f"Missing expected key algorithms, found: {algos}", level="ERROR")
            return False

        for key_el in keys:
            algo = key_el.get("algorithm")
            priv_text = (key_el.findtext("PrivateKey") or "").strip()
            if algo == "ecdsa" and (
                "-----BEGIN EC PRIVATE KEY-----" not in priv_text
                or "EC PARAMETERS" in priv_text
            ):
                log("EC PrivateKey is not pure SEC1 PEM", level="ERROR")
                return False
            if algo == "rsa" and (
                "-----BEGIN RSA PRIVATE KEY-----" not in priv_text
                or "-----BEGIN PRIVATE KEY-----" in priv_text
            ):
                log("RSA PrivateKey is not PKCS#1 PEM", level="ERROR")
                return False

            chain_el = key_el.find("CertificateChain")
            if chain_el is None:
                log(f"Missing CertificateChain for {algo}", level="ERROR")
                return False
            declared = (chain_el.findtext("NumberOfCertificates") or "").strip()
            certs = chain_el.findall("Certificate")
            if declared != str(expected_count) or len(certs) != expected_count:
                log(
                    f"{algo} cert count mismatch: declared={declared}, "
                    f"actual={len(certs)}, expected={expected_count}",
                    level="ERROR",
                )
                return False
    else:
        log("lxml not installed, skipping structural XML validation", level="WARN")

    return True


def run_prettify_script(xml_path: str) -> bool:
    prettify_script = os.path.join(os.path.dirname(__file__), "prettify_xml.py")
    if not os.path.exists(prettify_script):
        log("prettify_xml.py not found, skipping prettification", level="WARN")
        return True
    res = run_cmd([sys.executable, prettify_script, xml_path, "--overwrite"], capture=True)
    return res.returncode == 0


def cleanup_intermediates(out_dir: str, keep_files: List[str]) -> None:
    keep_set = set(keep_files)
    removed = 0
    for item in os.listdir(out_dir):
        path = os.path.join(out_dir, item)
        if os.path.isfile(path) and item not in keep_set:
            os.remove(path)
            removed += 1
    log(f"Cleaned {removed} intermediate files from {os.path.basename(out_dir)}", console=False)


def generate_edition(edition: str, org_label: str, xml_name: str, batch_dir: str) -> bool:
    out_dir = os.path.join(batch_dir, edition)
    os.makedirs(out_dir, exist_ok=True)
    log(f"=== Generating {org_label} keybox ({xml_name}) ===")

    cnf_src = os.path.join(os.path.dirname(__file__), "openssl_aosp.cnf")
    cnf_dst = os.path.join(out_dir, "openssl_aosp.cnf")
    if not os.path.exists(cnf_src):
        log(f"openssl_aosp.cnf not found at {cnf_src}", level="ERROR")
        return False
    shutil.copyfile(cnf_src, cnf_dst)

    ok_ec, ec_priv_path, ec_certs = generate_algo_chain("ec", org_label, out_dir, cnf_dst)
    if not ok_ec:
        return False

    ok_rsa, rsa_priv_path, rsa_certs = generate_algo_chain("rsa", org_label, out_dir, cnf_dst)
    if not ok_rsa:
        return False

    rand_suffix = "".join(choice(CHARSET) for _ in range(8))
    device_id = f"aosp-{edition}-{rand_suffix}"

    keybox_xml = KEYBOX_TEMPLATE.format(
        device_id=device_id,
        ec_priv=read_text(ec_priv_path),
        rsa_priv=read_text(rsa_priv_path),
        count=CHAIN_LENGTH,
        ec_chain=format_chain_xml([read_text(p) for p in ec_certs]),
        rsa_chain=format_chain_xml([read_text(p) for p in rsa_certs]),
    )

    if not validate_keybox_xml(keybox_xml, CHAIN_LENGTH):
        return False

    xml_path = os.path.join(out_dir, xml_name)
    write_text(xml_path, keybox_xml)

    if not run_prettify_script(xml_path):
        log("Prettify failed, keeping unprettified valid XML", level="WARN")

    # Re-validate after prettifying
    final_xml = read_text(xml_path)
    if not validate_keybox_xml(final_xml, CHAIN_LENGTH):
        return False

    # Copy ready-to-use XML to batch root directory
    top_xml_path = os.path.join(batch_dir, xml_name)
    shutil.copyfile(xml_path, top_xml_path)

    keep_files = [
        xml_name,
        "ecPrivateKey.pem",
        "rsaPrivateKey.pem",
        "ecCert_1.pem", "ecCert_2.pem", "ecCert_3.pem",
        "rsaCert_1.pem", "rsaCert_2.pem", "rsaCert_3.pem",
        "openssl_aosp.cnf",
    ]
    cleanup_intermediates(out_dir, keep_files)

    size_bytes = os.path.getsize(xml_path)
    log(f"Generated {top_xml_path} (DeviceID={device_id}, {size_bytes} bytes)", level="OK")
    return True


def press_enter_to_exit() -> None:
    is_ci = any(
        os.environ.get(k)
        for k in ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "CIRCLECI", "TRAVIS", "JENKINS_URL")
    )
    if not is_ci and sys.stdin.isatty():
        try:
            input("Press Enter to exit...")
        except (EOFError, KeyboardInterrupt):
            pass


def main() -> int:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-UTC")
    batch_dir = os.path.join(os.getcwd(), f"{timestamp}-aosp-chain{CHAIN_LENGTH}")
    os.makedirs(batch_dir, exist_ok=True)
    init_logging(os.path.join(batch_dir, "generation.log"))

    try:
        log("AOSP Keybox Generator (TEE + StrongBox, 3-cert CA chains)")
        log(f"Python: {sys.version.splitlines()[0]}")

        ossl = run_cmd(["openssl", "version"], capture=True)
        if ossl.returncode != 0:
            log("OpenSSL not found in PATH", level="ERROR")
            return EXIT_FAILURE
        log(f"OpenSSL: {ossl.stdout.strip()}")

        for edition, org_label, xml_name in EDITIONS:
            if not generate_edition(edition, org_label, xml_name, batch_dir):
                log(f"Failed generating {edition} keybox", level="ERROR")
                return EXIT_FAILURE

        log(f"All keyboxes generated cleanly in: {os.path.basename(batch_dir)}", level="OK")
        return EXIT_SUCCESS
    except KeyboardInterrupt:
        log("Interrupted by user", level="WARN")
        return EXIT_FAILURE
    except Exception as e:
        log_exception(e, "main")
        return EXIT_FAILURE
    finally:
        close_logging()
        press_enter_to_exit()


if __name__ == "__main__":
    sys.exit(main())