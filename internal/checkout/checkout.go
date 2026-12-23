// Package checkout ties the running executable and the exact configuration
// bytes to two reviewed commits without consulting any remote.
package checkout

import (
	"bytes"
	"os/exec"
	"runtime/debug"
	"strings"
)

type Version struct {
	dir      string
	revision string
	clean    bool
}

func git(dir string, args ...string) ([]byte, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	return cmd.Output()
}

func Inspect(dir string) Version {
	v := Version{dir: dir}
	if dir == "" {
		return v
	}
	prefix, err := git(dir, "rev-parse", "--show-prefix")
	if err != nil || len(bytes.TrimSpace(prefix)) != 0 {
		return v
	}
	head, err := git(dir, "rev-parse", "--verify", "HEAD")
	if err != nil {
		return v
	}
	v.revision = strings.TrimSpace(string(head))
	status, err := git(dir, "status", "--porcelain", "--untracked-files=all", "--ignore-submodules=none")
	v.clean = err == nil && len(status) == 0
	return v
}

func Build(dir string) Version {
	v := Version{dir: dir}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return v
	}
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			v.revision = setting.Value
		case "vcs.modified":
			v.clean = setting.Value == "false"
		}
	}
	return v
}

func (v Version) String() string {
	if v.revision == "" {
		return "不明"
	}
	if !v.clean {
		return v.revision + "（未コミットの変更あり、または検査失敗）"
	}
	return v.revision
}

func (v Version) Clean() bool {
	return v.revision != "" && v.clean && v == Inspect(v.dir)
}

func (v Version) Matches(data []byte) bool {
	if !v.Clean() {
		return false
	}
	committed, err := git(v.dir, "show", v.revision+":grant.json")
	return err == nil && bytes.Equal(data, committed)
}
