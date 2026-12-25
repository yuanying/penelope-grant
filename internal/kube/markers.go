package kube

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/yuanying/penelope-grant/internal/access"
	"github.com/yuanying/penelope-grant/internal/config"
)

type mark struct {
	Agent      string    `json:"agent"`
	Permission string    `json:"permission"`
	ID         string    `json:"id"`
	Expires    time.Time `json:"expires"`
}

func (m mark) valid() bool {
	return config.ValidName(m.Agent) && config.ValidName(m.Permission) && access.ValidID(m.ID) && !m.Expires.IsZero()
}
func (m mark) matches(p config.Permission) bool { return m.Agent == p.Agent && m.Permission == p.Name }

func (s Session) show() ([]mark, error) {
	for _, t := range s.Planes {
		body, code := s.plane(t, program+"show", nil, nil, "")
		var marks []mark
		if code != 0 || json.Unmarshal(body, &marks, json.RejectUnknownMembers(true)) != nil || marks == nil {
			continue
		}
		for _, m := range marks {
			if !m.valid() {
				return nil, errors.New("印が不正で状態が分からない")
			}
		}
		return marks, nil
	}
	return nil, errors.New("発行役に確認できず、窓の状態が分からない")
}

func (s Session) List() error {
	if s.Kube == nil {
		return nil
	}
	marks, err := s.show()
	if err != nil {
		return err
	}
	for _, m := range marks {
		state := "開いている"
		if !m.Expires.After(time.Now()) {
			state = "期限切れ・閉じていない"
		}
		if _, err := fmt.Fprintf(s.Out, "kube %s %s %s %s 期限 %s\n", m.ID, m.Agent, m.Permission, state, m.Expires.Local().Format(time.RFC3339)); err != nil {
			return err
		}
	}
	return nil
}

func (s Session) hasReceipt(agent, id string) (bool, error) {
	if s.Store == "" {
		return false, nil
	}
	_, err := s.Store.Read(agent, id)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// RevokeID returns false, nil only when the caller should try SSH.
func (s Session) RevokeID(id string, agents []config.Agent, selected string) (bool, error) {
	direct := access.DirectKubeID(id)
	for _, a := range agents {
		if selected != "" && a.Name != selected {
			continue
		}
		if exists, err := s.hasReceipt(a.Name, id); err != nil || exists {
			return false, err
		}
	}
	marks, err := s.show()
	if err != nil {
		if direct {
			return false, err
		}
		_, _ = fmt.Fprintf(s.Out, "kube の印を確認できません（%v）。SSH の申請を確認します。\n", err)
		return false, nil
	}
	var found mark
	for _, m := range marks {
		if m.ID == id {
			if found.ID != "" {
				return false, errors.New("印の ID が重複しています")
			}
			found = m
		}
	}
	if found.ID == "" && !direct {
		return false, nil
	}
	for _, a := range agents {
		if a.Name == found.Agent && (selected == "" || selected == a.Name) {
			s.Agent = a
			return true, s.Revoke(found.Permission)
		}
	}
	return false, errors.New("指定の印と住人を確認できません。list で確認してください")
}

func (s Session) Revoke(name string) error {
	p, err := s.permission(name)
	if err != nil {
		return err
	}
	return s.close(p)
}

func (s Session) RevokeAll(agents []config.Agent) error {
	var result error
	if s.Kube != nil {
		for _, p := range s.Kube.Permissions {
			i := slices.IndexFunc(agents, func(a config.Agent) bool { return a.Name == p.Agent })
			if i < 0 {
				result = errors.Join(result, fmt.Errorf("%s: 住人が設定にありません", p.Agent))
				continue
			}
			s.Agent = agents[i]
			result = errors.Join(result, s.close(p))
		}
	}
	return result
}

func (s Session) close(p config.Permission) error {
	for _, t := range s.Planes {
		body, code := s.plane(t, program+"revoke "+p.Agent+" "+p.Name, nil, nil, "")
		if code == 4 {
			// Never retry a confirmed reopening on another machine.
			var m mark
			if json.Unmarshal(body, &m, json.RejectUnknownMembers(true)) == nil && m.valid() && m.matches(p) {
				return fmt.Errorf("%s %s: 閉じていない。別の発行の窓が開いている %s 期限 %s", p.Agent, p.Name, m.ID, m.Expires.Local().Format(time.RFC3339))
			}
			break
		}
		var reply struct {
			Closed bool `json:"closed"`
		}
		if code != 0 || json.Unmarshal(body, &reply, json.RejectUnknownMembers(true)) != nil || !reply.Closed {
			continue
		}
		_, reportErr := fmt.Fprintf(s.Out, "%s %s: 閉じた %s\n", p.Agent, p.Name, time.Now().Format(time.RFC3339))
		if s.patch(t, p, nil, false) {
			s.notify(t)
		} else {
			_, err := fmt.Fprintf(s.Out, "閉じた。届け先 %s の掃除は残っている\n", s.destination(t))
			reportErr = errors.Join(reportErr, err)
		}
		_, err := fmt.Fprintln(s.Out, p.AfterClose)
		return errors.Join(reportErr, err)
	}
	return fmt.Errorf("%s %s: 閉じられない。発行役の応答を確認してください", p.Agent, p.Name)
}
