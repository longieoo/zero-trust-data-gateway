#!/usr/bin/env bash
set -euo pipefail

python -m pip install --upgrade pip
python -m pip install -r requirements-lock.txt -r requirements-audit.txt

curl -fsSL https://github.com/open-policy-agent/opa/releases/download/v1.4.2/opa_linux_amd64_static -o /tmp/opa
curl -fsSL https://github.com/open-policy-agent/opa/releases/download/v1.4.2/opa_linux_amd64_static.sha256 -o /tmp/opa.sha256
echo "$(cut -d ' ' -f1 /tmp/opa.sha256)  /tmp/opa" | sha256sum -c -
sudo install -m 0755 /tmp/opa /usr/local/bin/opa
rm -f /tmp/opa /tmp/opa.sha256

python -m scripts.portfolio init
