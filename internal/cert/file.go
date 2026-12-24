package cert

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/yuanying/penelope-grant/internal/config"
	"golang.org/x/crypto/ssh"
)

// FileCA holds a key only between confirmation and a single signature.
type FileCA struct {
	Path, PublicKey string
	Until           time.Time
	TTY             *os.File
	key             ed25519.PrivateKey
}

func (f *FileCA) Close() {
	clear(f.key)
	f.key = nil
}

func (f *FileCA) Sign(s Spec) (string, error) {
	defer f.Close()
	if f.key == nil || s.CA != f.PublicKey || !time.Now().Before(f.Until) {
		return "", errors.New("CA が未解錠・不一致・期限切れです")
	}
	signer, err := ssh.NewSignerFromKey(f.key)
	if err != nil {
		return "", errors.New("CA を使えません")
	}
	pub, err := config.Key(s.PublicKey, ssh.KeyAlgoED25519)
	if err != nil {
		return "", err
	}
	c := ssh.Certificate{
		Key: pub, CertType: ssh.UserCert, KeyId: s.ID,
		ValidPrincipals: s.Principals,
		ValidAfter:      uint64(s.From.Unix()),
		ValidBefore:     uint64(s.Before.Unix()),
	}
	if s.Command != "" {
		c.CriticalOptions = map[string]string{"force-command": s.Command}
	} else {
		c.CriticalOptions = map[string]string{"source-address": s.Source}
		c.Extensions = map[string]string{"permit-pty": ""}
	}
	if err := c.SignCert(rand.Reader, signer); err != nil {
		return "", errors.New("CA の署名に失敗しました")
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(&c))), nil
}
