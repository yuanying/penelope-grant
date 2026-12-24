package cert_test

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/yuanying/penelope-grant/internal/cert"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

const testPhrase = "only for disposable test keys"

func testFile(t *testing.T, passphrase string) (cert.FileCA, cert.Spec) {
	t.Helper()
	s, _ := sample(t)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	s.CA = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	var block *pem.Block
	if passphrase != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
	} else {
		block, err = ssh.MarshalPrivateKey(priv, "")
	}
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := dir + "/demo"
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	return cert.FileCA{Path: path, PublicKey: s.CA, Until: time.Now().Add(time.Hour)}, s
}

func terminal(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = master.Close() })
	fd := int(master.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	tty, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tty.Close() })
	return tty, master
}

func TestRejectBeforePrompt(t *testing.T) {
	for _, bad := range []string{"平文", "権限", "ディレクトリ", "リンク", "期限切れ", "端末"} {
		t.Run(bad, func(t *testing.T) {
			f, _ := testFile(t, "")
			f.TTY, _ = terminal(t)
			var err error
			switch bad {
			case "権限":
				err = os.Chmod(f.Path, 0644)
			case "ディレクトリ":
				err = os.Chmod(strings.TrimSuffix(f.Path, "/demo"), 0755)
			case "リンク":
				err = os.Symlink(f.Path, f.Path+"-link")
				f.Path += "-link"
			case "期限切れ":
				f.Until = time.Now()
			case "端末":
				f.TTY, err = os.Open(os.DevNull)
				if err == nil {
					defer func() { _ = f.TTY.Close() }()
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := f.Unlock(); err == nil || !strings.Contains(err.Error(), bad) {
				t.Fatal(err)
			}
		})
	}
}

func unlock(t *testing.T, f *cert.FileCA, answers ...string) error {
	t.Helper()
	tty, master := terminal(t)
	f.TTY = tty
	if _, err := fmt.Fprintln(master, "queued"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		err := f.Unlock()
		_, _ = fmt.Fprint(tty, "done:")
		done <- err
	}()
	reader := bufio.NewReader(master)
	for _, answer := range answers {
		prompt, err := reader.ReadString(':')
		if err != nil || !strings.Contains(prompt, "demo") || strings.Contains(prompt, testPhrase) {
			t.Fatal(prompt, err)
		}
		state, e := unix.IoctlGetTermios(int(tty.Fd()), unix.TCGETS)
		if e != nil || state.Lflag&unix.ECHO != 0 {
			t.Fatal("echo enabled at prompt")
		}
		if _, err := fmt.Fprintln(master, answer); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case err := <-done:
		state, e := unix.IoctlGetTermios(int(tty.Fd()), unix.TCGETS)
		if e != nil || state.Lflag&unix.ECHO == 0 {
			t.Fatal("echo not restored")
		}
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("unlock did not return")
		return nil
	}
}

func TestRefuseShortPassphraseEvenWhenItUnlocksTheKey(t *testing.T) {
	phrase := strings.Repeat("あ", 19)
	f, _ := testFile(t, phrase)
	if err := unlock(t, &f, phrase, phrase, phrase, phrase); err == nil {
		t.Fatal("accepted fewer than 20 characters")
	}
}

func TestInterruptRestoresEcho(t *testing.T) {
	f, _ := testFile(t, testPhrase)
	tty, master := terminal(t)
	f.TTY = tty
	done := make(chan error, 1)
	go func() { done <- f.Unlock() }()
	if _, err := bufio.NewReader(master).ReadString(':'); err != nil {
		t.Fatal(err)
	}
	if err := unix.Kill(os.Getpid(), unix.SIGINT); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("ignored interrupt")
		}
		state, e := unix.IoctlGetTermios(int(tty.Fd()), unix.TCGETS)
		if e != nil || state.Lflag&unix.ECHO == 0 {
			t.Fatal("echo not restored")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not abort")
	}
}

func TestRejectDifferentPrivateKey(t *testing.T) {
	f, s := testFile(t, testPhrase)
	f.PublicKey = s.PublicKey
	if err := unlock(t, &f, testPhrase); err == nil || !strings.Contains(err.Error(), "公開鍵") {
		t.Fatal(err)
	}
}

func TestFileCASignsOnlyReviewedScope(t *testing.T) {
	for _, command := range []string{"", "issue iris repair 3600 file-20260101-abcd"} {
		f, s := testFile(t, testPhrase)
		if command != "" {
			s.Command, s.Source = command, ""
			s.Principals = []string{"kube-issuer:demo"}
			s.ID = "kube/iris/file-20260101-abcd"
		}
		if err := unlock(t, &f, "short", testPhrase+"wrong", testPhrase); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(f.Path); err != nil {
			t.Fatal(err)
		}
		line, err := f.Sign(s)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Verify(line); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Sign(s); err == nil {
			t.Fatal("reused unlocked CA")
		}
	}
}
