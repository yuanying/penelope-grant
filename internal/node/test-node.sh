#!/bin/bash
# Replaces the runner's system SSH configuration. Never run on a shared host.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
export NODE_TEST_DIR
NODE_TEST_DIR=$(mktemp -d)
cd "$NODE_TEST_DIR"
for key in host admin ca client; do
    ssh-keygen -q -t ed25519 -C '' -N '' -f "$key"
done
echo "[192.0.2.2]:2222 $(ssh-keygen -y -f host)" > known
printf 'Match User testresident\n  AuthorizedKeysFile .ssh/authorized_keys\n' > conflict
printf 'Match User testsecond Address 192.0.2.2\n  AuthorizedKeysFile .ssh/authorized_keys\n' > second-conflict
sudo ip addr add 192.0.2.2/32 dev lo
# Route the webhook exclusively to a local TLS server on this disposable VM.
echo '192.0.2.2 hooks.slack.com' | sudo tee -a /etc/hosts >/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -subj /CN=hooks.slack.com -addext subjectAltName=DNS:hooks.slack.com,IP:192.0.2.2 \
    -keyout sink.key -out sink.crt
sudo install -m 0644 sink.crt /usr/local/share/ca-certificates/test-sink.crt
sudo update-ca-certificates
sudo sysctl -w net.ipv4.ip_unprivileged_port_start=443
sudo useradd -m -s /bin/bash keeper
sudo install -d -m 0700 -o keeper /home/keeper/.ssh
sudo install -m 0600 -o keeper admin.pub /home/keeper/.ssh/authorized_keys
echo 'keeper ALL=(ALL:ALL) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/keeper >/dev/null
# visudo -c checks every included file, including the image's runner rule.
sudo chmod 0440 /etc/sudoers.d/keeper /etc/sudoers.d/runner
sudo visudo -c
sudo install -m 0600 host /etc/ssh/test_host_key
sudo systemctl disable --now ssh.socket || true
sudo tee /etc/ssh/sshd_config >/dev/null <<'EOF'
Include /etc/ssh/sshd_config.d/*.conf
ListenAddress 192.0.2.2
Port 2222
HostKey /etc/ssh/test_host_key
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM yes
Subsystem sftp internal-sftp
EOF
sudo systemctl restart ssh.service
eval "$(ssh-agent -s)"
trap 'ssh-agent -k >/dev/null' EXIT
ssh-add admin
cd -
go test -v -count=1 -timeout=4m -tags=nodeintegration ./internal/node -run '^TestRealNode$'
