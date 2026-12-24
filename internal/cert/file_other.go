//go:build !linux

package cert

import "errors"

func (*FileCA) Unlock() error { return errors.New("ファイルの CA は Linux 専用です") }
