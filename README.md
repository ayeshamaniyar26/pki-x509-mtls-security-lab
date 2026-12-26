# PKI X.509 mTLS Security Lab

![Python](https://img.shields.io/badge/Python-3.x-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-dashboard-000000?logo=flask&logoColor=white)
![OpenSSL](https://img.shields.io/badge/OpenSSL-certificate%20validation-721412)
![Security](https://img.shields.io/badge/domain-network%20security-16a34a)

A practical Public Key Infrastructure laboratory that demonstrates X.509 certificate inspection, trust relationships, certificate failure cases and mutual TLS authentication.

## What this project demonstrates

- Inspecting certificate subject, issuer, validity, SAN, serial number, key size and signature algorithm
- Comparing public certificates from Google, GitHub and Microsoft
- Testing valid, expired, self-signed and wrong-host certificates
- Creating a controlled Certificate Authority and trust store
- Running a Flask certificate-analysis dashboard
- Establishing a client-server mutual TLS connection where both sides authenticate
- Using OpenSSL to verify certificate chains and TLS handshakes

## Architecture

```text
                 ┌─────────────────────────┐
                 │ Flask certificate UI    │
                 └────────────┬────────────┘
                              │ OpenSSL
                 ┌────────────▼────────────┐
                 │ X.509 inspection/tests  │
                 └────────────┬────────────┘
                              │
        ┌─────────────────────▼─────────────────────┐
        │ Certificate Authority and trusted CA store │
        └─────────────────────┬─────────────────────┘
                              │
       Client certificate ◄── mTLS ──► Server certificate
                              │
                   Both identities validated
```

## Project structure

```text
ca/                 CA certificate used by the demonstration
client/             client certificate configuration
server/             HTTPS server and certificate configuration
verifier/           trusted and untrusted certificate fixtures
test-certificates/  public and controlled test certificates
web-app/            Flask dashboard
screenshots/        dashboard and test-result screenshots
```

## Run the dashboard locally

```bash
python -m venv .venv
```

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
pip install Flask
cd web-app
python app.py
```

Linux or macOS:

```bash
source .venv/bin/activate
pip install Flask
cd web-app
python app.py
```

Open `http://127.0.0.1:5000`.

OpenSSL must be installed and available on `PATH` for live certificate analysis.

## Mutual TLS demonstration

The mTLS server requires a client certificate and validates it against the configured CA. The client validates the server certificate using the same trust relationship. Use freshly generated local keys and certificates for your own environment.

```bash
openssl s_client -connect HOST:5443 \
  -cert client/client.crt \
  -key client/client.key \
  -CAfile ca/ca.crt
```

Private keys are intentionally excluded from this public repository. Generate replacement keys locally before running the mTLS demonstration.

## Screenshots

### Certificate dashboard

![PKI certificate dashboard](screenshots/dashboard.png)

### Certificate analysis

![Certificate analysis result](screenshots/certificate-analysis.png)

### Live mTLS verification

These captures show the mTLS server running with client certificates required and the completed handshake verified by the dashboard.

![mTLS server started with TLS and client certificate authentication enabled](screenshots/mtls-server-started.jpeg)

![Successful mutual TLS connection in the dashboard](screenshots/mtls-success-dashboard.jpeg)

![mTLS result showing the established TLS connection and successful handshake](screenshots/mtls-result.jpeg)

### Certificate and trust diagnostics

![Certificate identity and trust relationship](screenshots/dashboard-certificate.jpeg)

![Google certificate fields and trust diagnostics](screenshots/google-certificate.jpeg)

![Certificate security diagnostics panel](screenshots/trust-diagnostics.jpeg)

## Security notes

- Never commit private keys, passwords or production certificates.
- The included certificate fixtures are for education and testing.
- The dashboard is an academic demonstration, not a production certificate-management service.
- Replace the sample private-key paths with locally generated credentials.

## Academic context

This project was developed for a Computer Network Security course to demonstrate Public Key Infrastructure, X.509 certificates, trust stores, TLS and mutual TLS.

