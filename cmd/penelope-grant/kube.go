package main

import (
	"errors"
	"time"

	"github.com/yuanying/penelope-grant/internal/config"
)

type kubeArgs struct {
	permission, to, plane string
	duration              time.Duration
}

// Keep these options local to the command; in particular never let a
// repeated --to silently override the intended recipient.
func parseKube(args []string, agent string) (kubeArgs, error) {
	var k kubeArgs
	invalid := errors.New("kube の引数を確認してください")
	issue := args[0] == "kube"
	if issue {
		k.duration = time.Hour
	} else {
		args = args[1:]
	}
	if len(args) < 4 || len(args)%2 != 0 || !config.ValidName(args[1]) {
		return k, invalid
	}
	k.permission = args[1]
	seen := map[string]bool{}
	for i := 2; i < len(args); i += 2 {
		flag, value := args[i], args[i+1]
		if seen[flag] {
			return k, invalid
		}
		seen[flag] = true
		switch {
		case flag == "--to" && config.ValidName(value):
			k.to = value
		case issue && flag == "--plane" && config.ValidName(value):
			k.plane = value
		case issue && flag == "--for":
			d, err := time.ParseDuration(value)
			if err != nil {
				return k, invalid
			}
			k.duration = d
		default:
			return k, invalid
		}
	}
	if k.to == "" || agent != "" && agent != k.to {
		return k, invalid
	}
	return k, nil
}
