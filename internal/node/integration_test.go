//go:build nodeintegration

package node

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuanying/penelope-grant/internal/config"
	"github.com/yuanying/penelope-grant/internal/receipt"
)

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// Only on a disposable runner prepared by test-node.sh. Never use a hardware CA.
func TestRealNode(t *testing.T) {
	dir := os.Getenv("NODE_TEST_DIR")
	if dir == "" {
		t.Fatal("run make test-node on a disposable runner")
	}
	run := func(argv ...string) string {
		t.Helper()
		data, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %s: %v", argv[0], data, err)
		}
		return strings.TrimSpace(string(data))
	}
	// The fake sink rejects deliveries until a real SSH login succeeds.
	listener, err := net.Listen("tcp", "192.0.2.2:443")
	if err != nil {
		t.Fatal(err)
	}
	var offline atomic.Bool
	offline.Store(true)
	failed := make(chan struct{}, 1)
	messages := make(chan string, 32)
	server := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/api/v1/namespaces/lab/secrets/iris-repair" && req.Method == "GET" && req.Header.Get("Authorization") == "Bearer fake.issuer.credential" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"reason":"NotFound","details":{"kind":"secrets","name":"iris-repair"}}`))
			return
		}
		var body struct{ Text string }
		if req.Method != "POST" || req.URL.Path != "/services/example/channel/fake-token" || json.NewDecoder(req.Body).Decode(&body) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if offline.Load() {
			select {
			case failed <- struct{}{}:
			default:
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		messages <- body.Text
		_, _ = w.Write([]byte("ok"))
	})}
	go func() { _ = server.ServeTLS(listener, dir+"/sink.crt", dir+"/sink.key") }()
	defer func() { _ = server.Close() }()
	expect := func(fields ...string) {
		t.Helper()
		select {
		case msg := <-messages:
			for _, field := range fields {
				if !strings.Contains(msg, field) {
					t.Fatalf("missing %s: %s", field, msg)
				}
			}
			if strings.Contains(msg, "sudo") || strings.Contains(msg, "nohup") {
				t.Fatal("command in notification")
			}
		case <-time.After(15 * time.Second):
			t.Fatalf("missing notification: %v", fields)
		}
	}
	s, r := fixture(t)
	s.ReadWebhook = func() ([]byte, error) {
		return []byte("https://" + "hooks.slack.com/services/example/channel/fake-token"), nil
	}
	target := &s.Agent.Targets[0]
	target.Port = 2222
	target.HostKeys = []string{run("ssh-keygen", "-y", "-f", dir+"/host")}
	s.Agent.User = "testresident"
	s.CAs[0].PublicKey = run("ssh-keygen", "-y", "-f", dir+"/ca")
	run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", dir+"/lost")
	lost := run("ssh-keygen", "-y", "-f", dir+"/lost")
	s.CAs = append(s.CAs, config.CA{Label: "lost", PublicKey: lost})
	r.Spec.PublicKey = run("ssh-keygen", "-y", "-f", dir+"/client")
	r.Spec.CA = s.CAs[0].PublicKey
	r.Hosts[0].User, r.Hosts[0].Port, r.Hosts[0].HostKeys = s.Agent.User, target.Port, target.HostKeys
	if err := s.Store.Save(r, true); err != nil {
		t.Fatal(err)
	}
	change := func(args ...string) error {
		t.Helper()
		s.In = strings.NewReader("alpha\n")
		err := s.Run(args)
		if strings.Contains(s.Out.(*bytes.Buffer).String(), "fake.relay.credential") || strings.Contains(s.Out.(*bytes.Buffer).String(), "fake-token") || strings.Contains(s.Out.(*bytes.Buffer).String(), "fake.issuer.credential") {
			t.Fatal("webhook disclosed")
		}
		t.Log(s.Out.(*bytes.Buffer).String())
		s.Out.(*bytes.Buffer).Reset()
		return err
	}
	must := func(args ...string) {
		t.Helper()
		if err := change(args...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	// A file under the expected name is not evidence of ownership.
	sudoFile := "/etc/sudoers.d/penelope-grant-testresident"
	run("sudo", "install", "-m", "440", "/dev/null", sudoFile)
	if err := change("deploy", "alpha"); err == nil || !strings.Contains(err.Error(), "unmanaged file") {
		t.Fatalf("failed to protect existing file: %v", err)
	}
	run("sudo", "rm", sudoFile)
	// An SSH login that already worked is not evidence that new logins work.
	// Remove only this test's admin key between preview and reload.
	adminKey := "/home/keeper/.ssh/authorized_keys"
	s.In = readerFunc(func(p []byte) (int, error) {
		run("sudo", "mv", adminKey, adminKey+".bak")
		return copy(p, "alpha\n"), nil
	})
	err = s.Run([]string{"deploy", "alpha"})
	run("sudo", "mv", adminKey+".bak", adminKey)
	if err == nil || !strings.Contains(err.Error(), "新しい SSH") || exec.Command("id", s.Agent.User).Run() == nil {
		t.Fatalf("failed admin probe did not roll back: %v", err)
	}
	// Earlier Match wins. Refuse, undo account/files and keep the admin route.
	conflict := "/etc/ssh/sshd_config.d/00-conflict.conf"
	run("sudo", "install", "-m", "644", dir+"/conflict", conflict)
	if change("deploy", "alpha") == nil {
		t.Fatal("ignored earlier Match")
	}
	if exec.Command("id", s.Agent.User).Run() == nil {
		t.Fatal("account survived rollback")
	}
	run("sudo", "rm", conflict)
	must("deploy", "alpha")
	s.Kube = &config.Kube{Cluster: "demo", ControlPlane: []string{"alpha"}, Namespace: "lab", Server: "192.0.2.2", Port: 443, Permissions: []config.Permission{{Agent: "iris", Name: "repair"}}}
	s.Planes = []config.Target{*target}
	must("deploy-issuer", "alpha")
	const program = "/etc/ssh/penelope-grant/penelope-issuer/issuer"
	const kubeconfig = "/etc/ssh/penelope-grant/penelope-issuer/kubeconfig"
	if run("sudo", "stat", "-c", "%u:%a", kubeconfig) != "0:600" {
		t.Fatal("kubeconfig must be root-only")
	}
	run("sudo", "install", "-D", "-m", "644", dir+"/sink.crt", "/etc/kubernetes/pki/ca.crt")
	provision := exec.Command("sudo", program, "install")
	provision.Stdin = strings.NewReader("fake.issuer.credential")
	if out, err := provision.CombinedOutput(); err != nil || len(out) != 0 {
		t.Fatal("issuer credential installation failed or produced output")
	}
	const issuerDir = "/etc/ssh/penelope-grant/penelope-issuer/"
	// Reproduce a deployment predating relay support, including its manifest.
	legacy := func() {
		run("sudo", "python3", "-c", `import json,pathlib
root=pathlib.Path("/etc/ssh/penelope-grant/penelope-issuer")
state=root/"state.json"
meta=json.loads(state.read_bytes())
path=root/"relay-kubeconfig"
del meta["files"][str(path)]
path.unlink()
state.write_text(json.dumps(meta))`)
	}
	legacy()
	must("deploy-issuer", "alpha")
	relay := exec.Command("sudo", program, "install-relay")
	relay.Stdin = strings.NewReader("fake.relay.credential")
	if out, err := relay.CombinedOutput(); err != nil || len(out) != 0 {
		t.Fatal("relay installation failed or produced output")
	}
	must("deploy-issuer", "alpha")
	for _, name := range []string{"relay-kubeconfig", "relay-credential"} {
		if run("sudo", "stat", "-c", "%u:%a", issuerDir+name) != "0:600" || exec.Command("sudo", "-u", config.IssuerUser, "test", "-r", issuerDir+name).Run() == nil {
			t.Fatal(name)
		}
	}
	if run("sudo", program, "show") != "[]" {
		t.Fatal("expected no markers")
	}
	s.ReadWebhook = func() ([]byte, error) { return []byte("invalid-fake-token"), nil }
	if err := change("deploy", "alpha", "--rotate-webhook"); err == nil || strings.Contains(err.Error(), "fake-token") {
		t.Fatal("accepted or exposed an invalid replacement")
	}
	s.ReadWebhook = func() ([]byte, error) { t.Fatal("asked again"); return nil, nil }
	must("deploy", "alpha")
	sign := func(principal, valid string) {
		run("ssh-keygen", "-q", "-s", dir+"/ca", "-I", r.Spec.ID, "-n", principal, "-V", valid, "-O", "clear", dir+"/client.pub")
	}
	ssh := func(user string, args ...string) *exec.Cmd {
		return exec.Command("ssh", append([]string{"-F", "/dev/null", "-p", "2222", "-oBatchMode=yes", "-oIdentitiesOnly=yes", "-oStrictHostKeyChecking=yes", "-oUserKnownHostsFile=" + dir + "/known", "-i", dir + "/client", "-l", user}, args...)...)
	}
	deny := func(user string) {
		t.Helper()
		out, err := ssh(user, target.Address, "true").CombinedOutput()
		if err == nil || !bytes.Contains(out, []byte("Permission denied")) {
			t.Fatalf("expected denial: %s %v", out, err)
		}
	}
	sign("kube-issuer:demo", "-1m:+1h")
	deny(s.Agent.User)
	if err := ssh("penelope-issuer", target.Address, "show").Run(); err == nil || err.(*exec.ExitError).ExitCode() != 2 {
		t.Fatal("issuer login must reach only the restricted shell")
	}
	sign("iris:beta", "-1m:+1h")
	deny(s.Agent.User)
	sign("iris:alpha", "-2h:-1h")
	deny(s.Agent.User)
	sign("iris:alpha", "-1m:+1h")
	deny(target.Admin)
	deny("penelope-issuer")
	pidFile := "/run/testresident.pid"
	cmd := ssh(s.Agent.User, target.Address, "sudo -n sh -c 'nohup sleep 600 </dev/null >/dev/null 2>&1 & echo $! > "+pidFile+"'")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("login: %s %v", out, err)
	}
	select {
	case <-failed:
	case <-time.After(10 * time.Second):
		t.Fatal("no failed delivery")
	}
	offline.Store(false)
	fp := strings.Fields(run("ssh-keygen", "-lf", dir+"/client.pub"))[1]
	expect("iris:alpha", "login ", "192.0.2.2", r.Spec.ID, fp)
	expect("iris:alpha", "end ", "192.0.2.2", r.Spec.ID, fp)
	// Admin probes and rejected logins must not appear before this marker.
	must("notify-test", "alpha")
	expect("iris:alpha", "test ")
	// A second resident shares the host and CA, not the login or revocation list.
	first := s.Agent
	secondAgent := first
	secondAgent.Name, secondAgent.User = "coral", "testsecond"
	secondAgent.Targets = []config.Target{*target}
	secondAgent.Targets[0].Source = config.Sources{"192.0.2.8/32", "192.0.2.2/32"}
	s.Agent = secondAgent
	s.ReadWebhook = func() ([]byte, error) {
		return []byte("https://hooks.slack.com/services/example/channel/fake-token"), nil
	}
	run("sudo", "install", "-m", "644", dir+"/second-conflict", conflict)
	if err := change("deploy", "alpha"); err == nil || !strings.Contains(err.Error(), "not effective") {
		t.Fatalf("ignored second source conflict: %v", err)
	}
	run("sudo", "rm", conflict)
	must("deploy", "alpha")
	deny(secondAgent.User)
	signSecond := func() {
		run("ssh-keygen", "-q", "-s", dir+"/ca", "-I", "coral/req-9", "-n", "coral:alpha", "-V", "-1m:+1h", "-O", "clear", "-O", "source-address=192.0.2.8/32,192.0.2.2/32", dir+"/client.pub")
	}
	signSecond()
	deny(first.User)
	s.Agent = first
	sign("iris:alpha", "-1m:+1h")
	pid := run("sudo", "cat", pidFile)
	run("sudo", "kill", "-0", pid)
	// The control sockets are readiness signals, not timers for authentication.
	open := func(socket string) *exec.Cmd {
		t.Helper()
		c := ssh(s.Agent.User, "-M", "-S", socket, "-N", target.Address)
		c.Stderr = os.Stderr
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(10 * time.Second)
		for {
			if _, err := os.Stat(socket); err == nil {
				return c
			}
			if time.Now().After(deadline) {
				t.Fatal("master not ready")
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	closed := func(c *exec.Cmd) {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- c.Wait() }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("SSH connection survived")
			_ = c.Process.Kill()
		}
	}
	mux, idle := open(dir+"/mux"), open(dir+"/idle")
	if out, err := ssh(s.Agent.User, "-S", dir+"/mux", target.Address, "true").CombinedOutput(); err != nil {
		t.Fatal(string(out), err)
	}
	must("revoke", r.ID)
	closed(mux)
	closed(idle)
	// One pair per authenticated transport, not per multiplexed command.
	expect("login ", r.Spec.ID)
	expect("login ", r.Spec.ID)
	expect("end ", r.Spec.ID)
	expect("end ", r.Spec.ID)
	must("notify-test", "alpha")
	expect("test ")
	if exec.Command("sudo", "kill", "-0", pid).Run() == nil {
		t.Fatal("root nohup survived")
	}
	deny(s.Agent.User)
	signSecond()
	if err := ssh(secondAgent.User, target.Address, "true").Run(); err != nil {
		t.Fatal("other resident revoked", err)
	}
	expect("coral:alpha", "login ", "coral/req-9")
	expect("coral:alpha", "end ", "coral/req-9")
	s.Agent = secondAgent
	must("undeploy", "alpha")
	s.Agent = first
	sign("iris:alpha", "-1m:+1h")
	must("deploy", "alpha")
	deny(s.Agent.User)
	run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", dir+"/other")
	run("mv", dir+"/other", dir+"/client")
	run("mv", dir+"/other.pub", dir+"/client.pub")
	sign("iris:alpha", "-1m:+1h")
	if out, err := ssh(s.Agent.User, target.Address, "true").CombinedOutput(); err != nil {
		t.Fatal(string(out), err)
	}
	if err := s.RevokeCA([]config.Agent{s.Agent}, "lost", func([]config.Agent) error { return nil }); err != nil {
		t.Fatal(err)
	}
	for _, user := range []string{s.Agent.User, config.IssuerUser} {
		lines := run("sudo", "cat", "/etc/ssh/penelope-grant/"+user+"/revoked")
		if !strings.Contains(lines, lost) || strings.Contains(lines, s.CAs[0].PublicKey) {
			t.Fatalf("unexpected revocations for %s: %s", user, lines)
		}
	}
	if out, err := ssh(s.Agent.User, target.Address, "true").CombinedOutput(); err != nil {
		t.Fatal("unaffected CA rejected", string(out), err)
	}
	// A second operator revokes an unrelated key at the same time as --all.
	// Neither update may disappear, including after rotating the CA.
	second := s
	second.Out = new(bytes.Buffer)
	second.Store = receipt.Store(t.TempDir() + "/records")
	run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", dir+"/spare")
	r.Spec.PublicKey = run("ssh-keygen", "-y", "-f", dir+"/spare")
	if err := second.Store.Save(r, true); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- second.Run([]string{"revoke", r.ID}) }()
	must("revoke", "--all")
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	deny(s.Agent.User)
	sign("kube-issuer:demo", "-1m:+1h")
	deny("penelope-issuer")
	must("undeploy-issuer", "alpha")
	run("sudo", "test", "!", "-e", kubeconfig)
	for _, name := range []string{"relay-kubeconfig", "relay-credential"} {
		run("sudo", "test", "!", "-e", issuerDir+name)
	}
	must("deploy-issuer", "alpha")
	legacy()
	must("undeploy-issuer", "alpha")
	if exec.Command("sudo", "test", "-e", "/etc/ssh/penelope-grant/penelope-issuer/credential").Run() == nil {
		t.Fatal("issuer credential survived undeploy")
	}
	s.Kube, s.Planes = nil, nil
	run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", dir+"/fresh")
	s.CAs[0].PublicKey = run("ssh-keygen", "-y", "-f", dir+"/fresh")
	must("deploy", "alpha")
	run("mv", dir+"/fresh", dir+"/ca")
	run("mv", dir+"/fresh.pub", dir+"/ca.pub")
	sign("iris:alpha", "-1m:+1h")
	if out, err := ssh(s.Agent.User, target.Address, "true").CombinedOutput(); err != nil {
		t.Fatal(string(out), err)
	}
	run("mv", dir+"/spare", dir+"/client")
	run("mv", dir+"/spare.pub", dir+"/client.pub")
	sign("iris:alpha", "-1m:+1h")
	deny(s.Agent.User)

	// A container-like process outside user.slice shares only the numeric UID.
	uid := run("id", "-u", s.Agent.User)
	run("sudo", "systemd-run", "--unit=shared-uid", "--slice=workloads.slice", "--property=Type=exec", "--uid="+uid, "/usr/bin/sleep", "120")
	other := run("systemctl", "show", "-p", "MainPID", "--value", "shared-uid.service")
	if other == "0" || run("sudo", "cat", "/proc/"+other+"/loginuid") == uid {
		t.Fatal("invalid UID collision fixture")
	}
	if err := change("revoke", r.ID); err == nil || !strings.Contains(err.Error(), other) {
		t.Errorf("unattributed process must prevent closure and be identified: %v", err)
	}
	if exec.Command("sudo", "kill", "-0", other).Run() != nil {
		t.Error("killed an unrelated workload")
	} else {
		run("sudo", "systemctl", "stop", "shared-uid.service")
	}

	// Even when the deny list is unsafe to update, cut established connections.
	run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", dir+"/last")
	run("mv", dir+"/last", dir+"/client")
	run("mv", dir+"/last.pub", dir+"/client.pub")
	sign("iris:alpha", "-1m:+1h")
	root := "/etc/ssh/penelope-grant/" + s.Agent.User
	unsafe := open(dir + "/unsafe")
	run("sudo", "chmod", "g+w", root)
	err = change("revoke", "--all")
	run("sudo", "chmod", "g-w", root)
	if err == nil || !strings.Contains(err.Error(), root) {
		t.Fatalf("expected unsafe directory: %v", err)
	}
	closed(unsafe)
	// A fresh login proves --all did not write through the unsafe directory.
	drift := open(dir + "/drift")
	run("sudo", "cp", "-p", sudoFile, dir+"/saved-rule")
	run("sudo", "truncate", "-s", "0", sudoFile)
	err = change("revoke", "--all")
	run("sudo", "cp", "-p", dir+"/saved-rule", sudoFile)
	if err == nil || !strings.Contains(err.Error(), sudoFile) {
		t.Fatalf("expected changed rule: %v", err)
	}
	closed(drift)
	deny(s.Agent.User)
	must("undeploy", "alpha")
	if exec.Command("systemctl", "is-active", "--quiet", "penelope-grant-notify-testresident.service").Run() == nil ||
		exec.Command("sudo", "test", "-e", root+"/webhook").Run() == nil {
		t.Fatal("notifier survived undeploy")
	}
	if exec.Command("id", s.Agent.User).Run() == nil {
		t.Fatal("account survived undeploy")
	}
}
