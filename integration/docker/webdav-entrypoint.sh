#!/bin/sh
set -euo pipefail
cat > /etc/wsgidav.yaml <<'EOF'
host: 0.0.0.0
port: 8080
provider_mapping:
  "/": "/data"
simple_dc:
  user_mapping:
    "*":
      tester:
        password: tester
http_authenticator:
  domain_controller: null
  accept_basic: true
  accept_digest: false
  default_to_digest: false
verbose: 1
EOF
exec wsgidav --config=/etc/wsgidav.yaml
