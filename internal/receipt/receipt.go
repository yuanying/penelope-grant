// Package receipt keeps the local evidence needed to revoke an uncertain grant.
package receipt

import (
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/yuanying/penelope-grant/internal/access"
	"github.com/yuanying/penelope-grant/internal/cert"
)

type Store string

type Record struct {
	Agent       string
	ID          string
	Spec        cert.Spec
	Hosts       []access.Host
	State       string
	Certificate string
}

func (s Store) path(agent, id string) string { return filepath.Join(string(s), agent+"."+id+".json") }

func (s Store) Read(agent, id string) (Record, error) {
	if !access.ValidID(id) || !filepath.IsLocal(agent) || filepath.Base(agent) != agent {
		return Record{}, errors.New("控えの名前が不正です")
	}
	return read(s.path(agent, id))
}
func read(path string) (Record, error) {
	var r Record
	data, err := os.ReadFile(path)
	if err != nil {
		return r, err
	}
	if json.Unmarshal(data, &r, json.RejectUnknownMembers(true)) != nil || r.Agent+"."+r.ID+".json" != filepath.Base(path) ||
		(r.State != "uncertain" && r.State != "delivered" && r.State != "closed") {
		return r, errors.New("控えの形式が不正です")
	}
	return r, nil
}

func (s Store) Uncertain() ([]Record, error) {
	return s.records(func(r Record) bool { return r.State == "uncertain" })
}

func (s Store) Open(agent string) ([]Record, error) {
	return s.records(func(r Record) bool { return r.Agent == agent && r.State != "closed" })
}

func (s Store) records(include func(Record) bool) ([]Record, error) {
	entries, err := os.ReadDir(string(s))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var records []Record
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		r, err := read(filepath.Join(string(s), e.Name()))
		if err != nil {
			return records, err
		}
		if include(r) {
			records = append(records, r)
		}
	}
	return records, nil
}

// Save atomically replaces a complete, synced file. The first write uses
// link instead of rename so two attempts cannot overwrite one another.
func (s Store) Save(r Record, first bool) error {
	dir := string(s)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("控えのディレクトリを本人専用にしてください")
	}
	f, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	err = json.MarshalWrite(f, r)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	path := s.path(r.Agent, r.ID)
	if first {
		err = os.Link(f.Name(), path)
	} else {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
