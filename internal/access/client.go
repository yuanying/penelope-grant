package access

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/yuanying/penelope-grant/internal/config"
)

type Client struct {
	Agent  config.Agent
	SSH    string
	Planes []config.Target
	Plane  func(config.Target, string, []byte) ([]byte, int)
}

type failure struct{ code int }

func (f failure) Error() string {
	return fmt.Sprintf("penelope-access: %s (exit %d)", []string{"", "通信または処理の失敗", "形式の誤り", "該当なし", "状態の食い違い"}[f.code], f.code)
}
func Code(err error) int {
	var f failure
	if errors.As(err, &f) {
		return f.code
	}
	return 1
}

type limited struct{ body bytes.Buffer }

func (w *limited) Write(p []byte) (int, error) {
	if w.body.Len()+len(p) > 4<<20 {
		return 0, errors.New("応答が大きすぎます")
	}
	return w.body.Write(p)
}

func (c Client) Call(op, id string, input []byte) ([]byte, error) {
	valid := op == "list" && id == "" || (op == "show" || op == "respond") && ValidID(id)
	if !valid {
		return nil, failure{2}
	}
	a := c.Agent
	route := config.Route{Destination: a.Destination, Kubectl: a.Kubectl, Pod: a.Pod}
	if a.Requests != nil {
		route = *a.Requests
	}
	command := append([]string{}, route.Kubectl...)
	command = append(command, "-n", a.Namespace, "exec", "-i", route.Pod, "-c", "backend", "--", "penelope-access", op)
	if id != "" {
		command = append(command, id)
	}
	if route.Destination == "" {
		for _, t := range c.Planes {
			body, code := c.Plane(t, strings.Join(command, " "), input)
			switch code {
			case 0:
				return body, nil
			case 1, 255:
				continue
			case 2, 3, 4:
				return nil, failure{code}
			default:
				return nil, failure{1}
			}
		}
		return nil, failure{1}
	}
	// Do not reuse a master which might already have agent forwarding.
	args := []string{"-T", "-a", "-S", "none", "-o", "ClearAllForwardings=yes", "-o", "StrictHostKeyChecking=yes", route.Destination}
	args = append(args, command...)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.SSH, args...)
	cmd.Stdin = bytes.NewReader(input)
	var out limited
	cmd.Stdout = &out
	// Never relay remote stderr (including escape sequences) to the terminal.
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() >= 2 && exit.ExitCode() <= 4 {
			return nil, failure{exit.ExitCode()}
		}
		return nil, failure{1}
	}
	return out.body.Bytes(), nil
}
