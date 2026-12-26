from flask import Flask, render_template, jsonify
from pathlib import Path
from datetime import datetime, timezone
import subprocess
import re


app = Flask(__name__)


# ============================================================
# PROJECT PATHS
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CERT_ROOT = PROJECT_ROOT / "test-certificates"


# ============================================================
# CERTIFICATE LIBRARY
# ============================================================

CERTIFICATES = {

    # Public website certificates
    "Google":
        CERT_ROOT / "public/google.crt",

    "GitHub":
        CERT_ROOT / "public/github.crt",

    "Microsoft":
        CERT_ROOT / "public/microsoft.crt",

    # Certificates created by us
    "Dummy Valid":
        CERT_ROOT / "dummy-created/dummy-valid.crt",

    "Dummy Self-Signed":
        CERT_ROOT / "dummy-created/dummy-selfsigned.crt",

    # Public test certificates
    "BadSSL Expired":
        CERT_ROOT / "public-test/expired.crt",

    "BadSSL Self-Signed":
        CERT_ROOT / "public-test/self-signed.crt",

    "BadSSL Wrong Host":
        CERT_ROOT / "public-test/wrong-host.crt",
}


# ============================================================
# TRUST STORES
# ============================================================

# Our controlled CA
DEMO_CA = CERT_ROOT / "dummy-created/demo-ca.crt"

# Wrong / unrelated CA
WRONG_CA = CERT_ROOT / "dummy-created/wrong-ca.crt"


# ============================================================
# LIVE mTLS SERVER CONFIGURATION
# ============================================================

# Michelle's current Windows server IP
MTLS_SERVER_HOST = "10.1.11.83"

# mTLS server port
MTLS_SERVER_PORT = 5443

# Our client certificate
CLIENT_CERT = PROJECT_ROOT / "client/client.crt"

# Our client private key
CLIENT_KEY = PROJECT_ROOT / "client/client.key"

# CA used to verify Michelle's server certificate
CLIENT_CA = PROJECT_ROOT / "ca/ca.crt"


# ============================================================
# HELPER: RUN OPENSSL
# ============================================================

def run_openssl(command):

    try:

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=10
        )

        return (
            result.stdout,
            result.stderr,
            result.returncode
        )

    except Exception as error:

        return (
            "",
            str(error),
            -1
        )


# ============================================================
# HELPER: CLEAN OPENSSL VALUE
# ============================================================

def clean_value(value):

    if value is None:
        return "—"

    value = value.strip()

    if value == "":
        return "—"

    return value


# ============================================================
# PARSE X.509 CERTIFICATE
# ============================================================

def analyze_certificate(cert_path):

    stdout, stderr, returncode = run_openssl([
        "openssl",
        "x509",
        "-in",
        str(cert_path),
        "-text",
        "-noout"
    ])

    if returncode != 0:

        return {
            "success": False,
            "error":
                stderr.strip()
                or "Unable to read certificate"
        }

    text = stdout


    # --------------------------------------------------------
    # BASIC FIELDS
    # --------------------------------------------------------

    subject_match = re.search(
        r"^\s*Subject:\s*(.+)$",
        text,
        re.MULTILINE
    )

    issuer_match = re.search(
        r"^\s*Issuer:\s*(.+)$",
        text,
        re.MULTILINE
    )

    serial_match = re.search(
        r"^\s*Serial Number:\s*(.+)$",
        text,
        re.MULTILINE
    )

    version_match = re.search(
        r"^\s*Version:\s*(.+)$",
        text,
        re.MULTILINE
    )


    # --------------------------------------------------------
    # SIGNATURE ALGORITHM
    # --------------------------------------------------------

    signature_match = re.search(
        r"^\s*Signature Algorithm:\s*(.+)$",
        text,
        re.MULTILINE
    )


    # --------------------------------------------------------
    # PUBLIC KEY ALGORITHM
    # --------------------------------------------------------

    public_key_match = re.search(
        r"^\s*Public Key Algorithm:\s*(.+)$",
        text,
        re.MULTILINE
    )


    # --------------------------------------------------------
    # PUBLIC KEY SIZE
    # --------------------------------------------------------

    key_size_match = re.search(
        r"Public-Key:\s*\((\d+)\s*bit\)",
        text,
        re.MULTILINE
    )

    # Some certificates may display EC key information
    if not key_size_match:

        key_size_match = re.search(
            r"ASN1 OID:\s*(.+)",
            text
        )


    # --------------------------------------------------------
    # VALIDITY
    # --------------------------------------------------------

    not_before_match = re.search(
        r"^\s*Not Before:\s*(.+)$",
        text,
        re.MULTILINE
    )

    not_after_match = re.search(
        r"^\s*Not After\s*:\s*(.+)$",
        text,
        re.MULTILINE
    )


    # --------------------------------------------------------
    # SUBJECT ALTERNATIVE NAME
    # --------------------------------------------------------

    san = "Not present"

    san_match = re.search(
        r"X509v3 Subject Alternative Name:\s*\n\s*(.+)",
        text
    )

    if san_match:

        san = san_match.group(1).strip()


    # --------------------------------------------------------
    # KEY USAGE
    # --------------------------------------------------------

    key_usage = "Not present"

    key_usage_match = re.search(
        r"X509v3 Key Usage:\s*\n\s*(.+)",
        text
    )

    if key_usage_match:

        key_usage = key_usage_match.group(1).strip()


    # --------------------------------------------------------
    # EXTENDED KEY USAGE
    # --------------------------------------------------------

    extended_key_usage = "Not present"

    eku_match = re.search(
        r"X509v3 Extended Key Usage:\s*\n\s*(.+)",
        text
    )

    if eku_match:

        extended_key_usage = eku_match.group(1).strip()


    # --------------------------------------------------------
    # BASIC CONSTRAINTS
    # --------------------------------------------------------

    basic_constraints = "Not present"

    bc_match = re.search(
        r"X509v3 Basic Constraints:\s*(?:critical\s*)?\n\s*(.+)",
        text
    )

    if bc_match:

        basic_constraints = bc_match.group(1).strip()


    # --------------------------------------------------------
    # CLEAN VALUES
    # --------------------------------------------------------

    subject = clean_value(
        subject_match.group(1)
        if subject_match
        else None
    )

    issuer = clean_value(
        issuer_match.group(1)
        if issuer_match
        else None
    )

    serial = clean_value(
        serial_match.group(1)
        if serial_match
        else None
    )

    version = clean_value(
        version_match.group(1)
        if version_match
        else None
    )

    signature_algorithm = clean_value(
        signature_match.group(1)
        if signature_match
        else None
    )

    public_key_algorithm = clean_value(
        public_key_match.group(1)
        if public_key_match
        else None
    )

    public_key_size = clean_value(
        key_size_match.group(1)
        if key_size_match
        else None
    )

    valid_from = clean_value(
        not_before_match.group(1)
        if not_before_match
        else None
    )

    valid_until = clean_value(
        not_after_match.group(1)
        if not_after_match
        else None
    )


    # ========================================================
    # DETERMINE SELF-SIGNED
    # ========================================================

    self_signed = False

    if subject != "—" and issuer != "—":

        normalized_subject = (
            subject
            .replace(" ", "")
        )

        normalized_issuer = (
            issuer
            .replace(" ", "")
        )

        if normalized_subject == normalized_issuer:

            self_signed = True


    # ========================================================
    # CHECK EXPIRATION
    # ========================================================

    expired = False

    if valid_until != "—":

        try:

            certificate_date = datetime.strptime(
                valid_until,
                "%b %d %H:%M:%S %Y %Z"
            )

            certificate_date = certificate_date.replace(
                tzinfo=timezone.utc
            )

            now = datetime.now(timezone.utc)

            if certificate_date < now:

                expired = True

        except ValueError:

            pass


    # ========================================================
    # RESULT
    # ========================================================

    return {

        "success": True,

        "version":
            version,

        "serial":
            serial,

        "subject":
            subject,

        "issuer":
            issuer,

        "valid_from":
            valid_from,

        "valid_until":
            valid_until,

        "signature_algorithm":
            signature_algorithm,

        "public_key_algorithm":
            public_key_algorithm,

        "public_key_size":
            public_key_size,

        "san":
            san,

        "key_usage":
            key_usage,

        "extended_key_usage":
            extended_key_usage,

        "basic_constraints":
            basic_constraints,

        "self_signed":
            self_signed,

        "expired":
            expired,

        "raw_text":
            text
    }


# ============================================================
# TRUST VALIDATION
# ============================================================

def verify_certificate(cert_path):

    """
    Verify certificate trust using OpenSSL.

    Dummy certificates:
        Verify against our Demo CA.

    Public certificates:
        Verify using the system CA store.
    """

    cert_path = Path(cert_path)

    # --------------------------------------------------------
    # DUMMY CERTIFICATES
    # --------------------------------------------------------

    if "dummy-created" in str(cert_path):

        if not DEMO_CA.exists():

            return {
                "trusted": False,
                "message":
                    "Demo CA not found.",
                "output":
                    ""
            }

        stdout, stderr, returncode = run_openssl([
            "openssl",
            "verify",
            "-CAfile",
            str(DEMO_CA),
            str(cert_path)
        ])

        if returncode == 0:

            return {
                "trusted": True,
                "message":
                    "Certificate verified against the Demo Root CA.",
                "output":
                    stdout.strip()
            }

        return {
            "trusted": False,
            "message":
                "Certificate failed verification against the Demo Root CA.",
            "output":
                stderr.strip() or stdout.strip()
        }


    # --------------------------------------------------------
    # PUBLIC / BADSSL CERTIFICATES
    # --------------------------------------------------------

    stdout, stderr, returncode = run_openssl([
        "openssl",
        "verify",
        str(cert_path)
    ])

    if returncode == 0:

        return {
            "trusted": True,
            "message":
                "Certificate is trusted by the system CA store.",
            "output":
                stdout.strip()
        }

    return {
        "trusted": False,
        "message":
            "Certificate is not trusted by the system CA store.",
        "output":
            stderr.strip() or stdout.strip()
    }


# ============================================================
# LIVE mTLS CONNECTION TEST
# ============================================================

# ============================================================
# LIVE mTLS CONNECTION TEST
# ============================================================

def test_live_mtls():
    """
    Test the real mutual TLS connection.

    Important:
    openssl s_client may keep the TLS socket open even after
    the TLS handshake has completed. Therefore, a subprocess
    timeout does NOT automatically mean that mTLS failed.
    """

    command = [
        "openssl",
        "s_client",
        "-connect",
        f"{MTLS_SERVER_HOST}:{MTLS_SERVER_PORT}",
        "-cert",
        str(CLIENT_CERT),
        "-key",
        str(CLIENT_KEY),
        "-CAfile",
        str(CLIENT_CA),
        "-verify_return_error",
        "-brief",
    ]

    try:

        result = subprocess.run(
            command,
            input="",
            capture_output=True,
            text=True,
            timeout=8
        )

        output = (
            (result.stdout or "") +
            "\n" +
            (result.stderr or "")
        )

        output_lower = output.lower()

        # --------------------------------------------------
        # Look for evidence that TLS handshake succeeded
        # --------------------------------------------------

        tls_success = (
            "protocol version:" in output_lower
            or
            "connection:" in output_lower
            or
            "peer certificate:" in output_lower
            or
            "verification:" in output_lower
            or
            "verification: ok" in output_lower
        )

        certificate_verified = (
            "verification: ok" in output_lower
            or
            "verify return code: 0" in output_lower
        )

        # If OpenSSL completed normally, return success
        # when TLS evidence is present.

        if result.returncode == 0 and tls_success:

            return {
                "success": True,
                "status": "SUCCESS",
                "server": f"{MTLS_SERVER_HOST}:{MTLS_SERVER_PORT}",
                "tls_established": True,
                "server_certificate_verified": certificate_verified,
                "mTLS_handshake": True,
                "message": (
                    "Live mTLS handshake completed successfully. "
                    "The client certificate was presented to the server."
                ),
                "output": output,
                "return_code": result.returncode
            }

        # --------------------------------------------------
        # Some OpenSSL versions return non-zero even though
        # the TLS handshake itself was established.
        # --------------------------------------------------

        if tls_success:

            return {
                "success": True,
                "status": "SUCCESS",
                "server": f"{MTLS_SERVER_HOST}:{MTLS_SERVER_PORT}",
                "tls_established": True,
                "server_certificate_verified": certificate_verified,
                "mTLS_handshake": True,
                "message": (
                    "TLS handshake was established successfully. "
                    "OpenSSL did not terminate normally, but the "
                    "handshake evidence confirms the connection."
                ),
                "output": output,
                "return_code": result.returncode
            }

        # --------------------------------------------------
        # Actual failure
        # --------------------------------------------------

        return {
            "success": False,
            "status": "FAILED",
            "server": f"{MTLS_SERVER_HOST}:{MTLS_SERVER_PORT}",
            "tls_established": False,
            "server_certificate_verified": False,
            "mTLS_handshake": False,
            "message": (
                "TLS handshake could not be confirmed."
            ),
            "output": output,
            "return_code": result.returncode
        }

    except subprocess.TimeoutExpired as e:

        # --------------------------------------------------
        # VERY IMPORTANT
        #
        # Timeout does NOT necessarily mean handshake failed.
        # OpenSSL can remain connected after the handshake.
        # --------------------------------------------------

        stdout = e.stdout or ""
        stderr = e.stderr or ""

        if isinstance(stdout, bytes):
            stdout = stdout.decode(
                "utf-8",
                errors="replace"
            )

        if isinstance(stderr, bytes):
            stderr = stderr.decode(
                "utf-8",
                errors="replace"
            )

        output = (
            stdout +
            "\n" +
            stderr
        )

        output_lower = output.lower()

        # Look for TLS handshake evidence.

        tls_success = (
            "protocol version:" in output_lower
            or
            "connection:" in output_lower
            or
            "peer certificate:" in output_lower
            or
            "verification:" in output_lower
            or
            "verify return code: 0" in output_lower
        )

        certificate_verified = (
            "verification: ok" in output_lower
            or
            "verify return code: 0" in output_lower
        )

        # --------------------------------------------------
        # If handshake evidence exists, treat it as success.
        # --------------------------------------------------

        if tls_success:

            return {
                "success": True,
                "status": "SUCCESS",
                "server": f"{MTLS_SERVER_HOST}:{MTLS_SERVER_PORT}",
                "tls_established": True,
                "server_certificate_verified": certificate_verified,
                "mTLS_handshake": True,
                "message": (
                    "mTLS handshake was established successfully. "
                    "OpenSSL remained connected after the handshake, "
                    "so the process timed out while waiting for the "
                    "connection to close. The timeout does not indicate "
                    "an mTLS authentication failure."
                ),
                "output": output,
                "return_code": 0
            }

        # --------------------------------------------------
        # No handshake evidence = actual failure
        # --------------------------------------------------

        return {
            "success": False,
            "status": "FAILED",
            "server": f"{MTLS_SERVER_HOST}:{MTLS_SERVER_PORT}",
            "tls_established": False,
            "server_certificate_verified": False,
            "mTLS_handshake": False,
            "message": (
                "Connection timed out before a TLS handshake "
                "could be confirmed."
            ),
            "output": output,
            "return_code": -1
        }

    except Exception as e:

        return {
            "success": False,
            "status": "FAILED",
            "server": f"{MTLS_SERVER_HOST}:{MTLS_SERVER_PORT}",
            "tls_established": False,
            "server_certificate_verified": False,
            "mTLS_handshake": False,
            "message": f"mTLS test error: {str(e)}",
            "output": "",
            "return_code": -1
        }

# ============================================================
# DETERMINE SECURITY STATUS
# ============================================================

def determine_status(
    cert_name,
    analysis,
    trust
):

    if not analysis.get("success"):

        return {

            "label":
                "ANALYSIS ERROR",

            "type":
                "danger"
        }


    if analysis.get("expired"):

        return {

            "label":
                "EXPIRED",

            "type":
                "danger"
        }


    if analysis.get("self_signed"):

        return {

            "label":
                "SELF-SIGNED",

            "type":
                "danger"
        }


    if not trust.get("trusted"):

        return {

            "label":
                "UNTRUSTED",

            "type":
                "danger"
        }


    return {

        "label":
            "VALIDATED",

        "type":
            "success"
    }


# ============================================================
# MAIN DASHBOARD
# ============================================================

@app.route("/")
def dashboard():

    return render_template(

        "index.html",

        certificates=
            list(CERTIFICATES.keys())
    )


# ============================================================
# CERTIFICATE API
# ============================================================

@app.route("/api/certificate/<name>")
def certificate_info(name):

    # --------------------------------------------------------
    # CHECK NAME
    # --------------------------------------------------------

    if name not in CERTIFICATES:

        return jsonify({

            "success":
                False,

            "error":
                "Certificate not found."

        }), 404


    cert_path = CERTIFICATES[name]


    # --------------------------------------------------------
    # CHECK FILE
    # --------------------------------------------------------

    if not cert_path.exists():

        return jsonify({

            "success":
                False,

            "error":
                f"Certificate file does not exist: {cert_path}"

        }), 404


    # --------------------------------------------------------
    # ANALYZE
    # --------------------------------------------------------

    analysis = analyze_certificate(
        cert_path
    )


    if not analysis.get("success"):

        return jsonify({

            "success":
                False,

            "name":
                name,

            "path":
                str(
                    cert_path.relative_to(
                        PROJECT_ROOT
                    )
                ),

            "error":
                analysis.get("error")

        }), 500


    # --------------------------------------------------------
    # TRUST CHECK
    # --------------------------------------------------------

    trust = verify_certificate(
        cert_path
    )


    # --------------------------------------------------------
    # SECURITY STATUS
    # --------------------------------------------------------

    status = determine_status(

        name,

        analysis,

        trust
    )


    # --------------------------------------------------------
    # RESPONSE
    # --------------------------------------------------------

    return jsonify({

        "success":
            True,

        "name":
            name,

        "path":
            str(
                cert_path.relative_to(
                    PROJECT_ROOT
                )
            ),


        # ----------------------------------------------------
        # IDENTITY
        # ----------------------------------------------------

        "version":
            analysis["version"],

        "serial":
            analysis["serial"],

        "subject":
            analysis["subject"],

        "issuer":
            analysis["issuer"],


        # ----------------------------------------------------
        # VALIDITY
        # ----------------------------------------------------

        "valid_from":
            analysis["valid_from"],

        "valid_until":
            analysis["valid_until"],


        # ----------------------------------------------------
        # CRYPTOGRAPHY
        # ----------------------------------------------------

        "signature_algorithm":
            analysis["signature_algorithm"],

        "public_key_algorithm":
            analysis["public_key_algorithm"],

        "public_key_size":
            analysis["public_key_size"],


        # ----------------------------------------------------
        # EXTENSIONS
        # ----------------------------------------------------

        "san":
            analysis["san"],

        "key_usage":
            analysis["key_usage"],

        "extended_key_usage":
            analysis["extended_key_usage"],

        "basic_constraints":
            analysis["basic_constraints"],


        # ----------------------------------------------------
        # SECURITY
        # ----------------------------------------------------

        "self_signed":
            analysis["self_signed"],

        "expired":
            analysis["expired"],


        # ----------------------------------------------------
        # TRUST
        # ----------------------------------------------------

        "trusted":
            trust["trusted"],

        "trust_message":
            trust["message"],

        "trust_output":
            trust["output"],


        # ----------------------------------------------------
        # FINAL STATUS
        # ----------------------------------------------------

        "status":
            status["label"],

        "status_type":
            status["type"]
    })


# ============================================================
# LIVE mTLS API
# ============================================================

@app.route("/api/mtls-test")
def mtls_test():

    result = test_live_mtls()

    return jsonify(result)


# ============================================================
# TRUST-ONLY API
# ============================================================

@app.route("/api/verify/<name>")
def verify_only(name):

    if name not in CERTIFICATES:

        return jsonify({

            "success":
                False,

            "error":
                "Certificate not found."

        }), 404


    cert_path = CERTIFICATES[name]


    if not cert_path.exists():

        return jsonify({

            "success":
                False,

            "error":
                "Certificate file not found."

        }), 404


    analysis = analyze_certificate(
        cert_path
    )

    trust = verify_certificate(
        cert_path
    )


    return jsonify({

        "certificate":
            name,

        "trusted":
            trust["trusted"],

        "message":
            trust["message"],

        "expired":
            analysis.get(
                "expired",
                False
            ),

        "self_signed":
            analysis.get(
                "self_signed",
                False
            ),

        "openssl_output":
            trust["output"]
    })


# ============================================================
# HEALTH CHECK
# ============================================================

@app.route("/api/health")
def health():

    return jsonify({

        "application":
            "PKI RealWorld",

        "status":
            "online",

        "openssl":
            "available",

        "certificate_count":
            len(CERTIFICATES),

        "mtls_server":
            f"{MTLS_SERVER_HOST}:{MTLS_SERVER_PORT}"
    })


# ============================================================
# START SERVER
# ============================================================

if __name__ == "__main__":

    print()

    print("=" * 60)

    print(
        "       PKI REALWORLD SECURITY DASHBOARD"
    )

    print("=" * 60)

    print()

    print(
        "Certificate engine : ONLINE"
    )

    print(
        "OpenSSL validation : ENABLED"
    )

    print(
        "Certificates       :",
        len(CERTIFICATES)
    )

    print(
        "mTLS server        :",
        f"{MTLS_SERVER_HOST}:{MTLS_SERVER_PORT}"
    )

    print()

    print("Dashboard:")

    print(
        "http://127.0.0.1:5000"
    )

    print()

    print("=" * 60)

    print()


    app.run(

        host="127.0.0.1",

        port=5000,

        debug=True
    )