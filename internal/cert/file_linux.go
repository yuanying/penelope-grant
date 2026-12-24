package cert

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

func (f *FileCA) Unlock() error {
	f.Close()
	if !term.IsTerminal(int(f.TTY.Fd())) {
		return errors.New("確認用の端末がありません")
	}
	if !time.Now().Before(f.Until) {
		return errors.New("CA は期限切れです")
	}
	data, err := readKey(f.Path)
	if err != nil {
		return err
	}
	defer clear(data)
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "OPENSSH PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("OpenSSH の鍵が必要です")
	}
	// Probe once, before prompting. Never fall back to plaintext after a failed unlock.
	var missing *ssh.PassphraseMissingError
	if _, err := ssh.ParseRawPrivateKey(data); !errors.As(err, &missing) || missing.PublicKey == nil {
		return errors.New("平文または不正な CA は使えません")
	}
	for attempt := 0; attempt <= 3; attempt++ {
		phrase, err := readPhrase(f.TTY, filepath.Base(f.Path))
		if err != nil {
			return err
		}
		if !utf8.Valid(phrase) || utf8.RuneCount(phrase) < 20 {
			clear(phrase)
			if _, err := fmt.Fprintln(f.TTY, "20 文字以上が必要です"); err != nil {
				return err
			}
			continue
		}
		raw, err := ssh.ParseRawPrivateKeyWithPassphrase(data, phrase)
		clear(phrase)
		if errors.Is(err, x509.IncorrectPasswordError) {
			continue
		}
		key, ok := raw.(*ed25519.PrivateKey)
		if err != nil || !ok {
			return errors.New("暗号化した Ed25519 の CA を開けません")
		}
		// Derive the public half rather than trusting a copy stored in the file.
		derived := ed25519.NewKeyFromSeed((*key)[:ed25519.SeedSize])
		clear(*key)
		pub, err := ssh.NewPublicKey(derived.Public())
		if err != nil || string(ssh.MarshalAuthorizedKey(pub)) != f.PublicKey+"\n" || !bytes.Equal(missing.PublicKey.Marshal(), pub.Marshal()) {
			clear(derived)
			return errors.New("CA の公開鍵が設定と違います")
		}
		if !time.Now().Before(f.Until) {
			clear(derived)
			return errors.New("CA は期限切れです")
		}
		f.key = derived
		return nil
	}
	return errors.New("CA のパスフレーズを確認できません")
}

func readKey(path string) ([]byte, error) {
	const flags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOCTTY
	dir, err := unix.Open(filepath.Dir(path), flags|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, errors.New("CA ディレクトリを開けません（リンク不可）")
	}
	defer func() { _ = unix.Close(dir) }()
	var st unix.Stat_t
	if unix.Fstat(dir, &st) != nil || int(st.Uid) != os.Getuid() || st.Mode != unix.S_IFDIR|0700 {
		return nil, errors.New("CA ディレクトリは本人所有・0700 が必要です")
	}
	fd, err := unix.Openat(dir, filepath.Base(path), flags, 0)
	if err != nil {
		return nil, errors.New("CA の鍵を開けません（リンク不可）")
	}
	file := os.NewFile(uintptr(fd), path)
	defer func() { _ = file.Close() }()
	if unix.Fstat(fd, &st) != nil || int(st.Uid) != os.Getuid() || st.Mode != unix.S_IFREG|0600 {
		return nil, errors.New("CA の鍵は本人所有・権限 0600 の通常ファイルにしてください")
	}
	const maxSize = 64 << 10
	data, err := io.ReadAll(io.LimitReader(file, maxSize+1))
	if err != nil || len(data) > maxSize {
		return nil, errors.New("CA の鍵を読めません")
	}
	return data, nil
}

func readPhrase(tty *os.File, label string) (phrase []byte, err error) {
	ctx, stop := signal.NotifyContext(context.Background(), unix.SIGINT, unix.SIGTERM, unix.SIGHUP, unix.SIGQUIT, unix.SIGTSTP)
	defer stop()
	fd := int(tty.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, err
	}
	hidden := *old
	hidden.Lflag &^= unix.ECHO | unix.ECHONL
	hidden.Lflag |= unix.ICANON | unix.ISIG
	// TCSETSF discards typeahead before displaying the prompt.
	if err := unix.IoctlSetTermios(fd, unix.TCSETSF, &hidden); err != nil {
		return nil, err
	}
	defer func() {
		restore := unix.IoctlSetTermios(fd, unix.TCSETSF, old)
		_, newline := fmt.Fprintln(tty)
		err = errors.Join(err, restore, newline, ctx.Err())
		if err != nil {
			clear(phrase)
			phrase = nil
		}
	}()
	if _, err := fmt.Fprintf(tty, "CA %s のパスフレーズ（非表示）:", label); err != nil {
		return nil, err
	}
	// Keep line editing, but allow cancellation even if a signal flushes a ready line.
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, unix.SetNonblock(fd, false)) }()
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for ctx.Err() == nil {
		n, e := unix.Poll(poll, 100)
		if e == unix.EINTR || e == nil && n == 0 {
			continue
		}
		if e != nil {
			return nil, e
		}
		buf := make([]byte, 4096)
		n, e = unix.Read(fd, buf)
		if e == unix.EAGAIN || e == unix.EINTR {
			continue
		}
		if e != nil || n < 1 || n == len(buf) || buf[n-1] != '\n' {
			clear(buf)
			return nil, errors.New("入力を中止しました")
		}
		return buf[:n-1], nil
	}
	return nil, ctx.Err()
}
