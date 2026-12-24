package cert

import (
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

func Identities() string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	data, err := exec.Command("/usr/sbin/sc_auth", "list-ctk-identities", "-t", "ssh").Output()
	if err != nil {
		return ""
	}
	return string(data)
}

// Identify the key by its fingerprint, not a potentially reused label.
// sc_auth localizes Valid To. Do not guess an ambiguous numeric day/month.
func Expiry(rows, fingerprint string, now time.Time) string {
	for row := range strings.SplitSeq(rows, "\n") {
		f := strings.Fields(row)
		if len(f) < 6 || f[1] != fingerprint {
			continue
		}
		for _, layout := range []string{"2006/1/2, 15:04", "2006/1/2 15:04", "2006-01-02 15:04", "02.01.06, 15:04", "1/2/06, 3:04 PM", "1/2/2006, 3:04 PM"} {
			n := len(strings.Fields(layout))
			date := strings.Join(f[len(f)-1-n:len(f)-1], " ")
			until, err := time.ParseInLocation(layout, date, time.Local)
			if err != nil {
				continue
			}
			return Remaining(until, now)
		}
	}
	if rows == "" {
		return "期限不明 (この端末では分かりません)"
	}
	return "期限不明 (sc_auth list-ctk-identities -t ssh で確認)"
}

func Remaining(until, now time.Time) string {
	left := until.Sub(now)
	if left <= 0 {
		return "警告: 期限切れ"
	}
	warn := ""
	if left < 30*24*time.Hour {
		warn = "警告: "
	}
	return fmt.Sprintf("%s残り %d 日 (%s)", warn, int(left.Hours()/24), until.Format("2006-01-02 15:04 MST"))
}
