package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"
)

const (
	statusHeartbeat = 2 * time.Second
	statusLifetime  = 6 * statusHeartbeat
)

const (
	hostRole   = "host"
	clientRole = "client"
)

type sessionSnapshot struct {
	ID      string
	Role    string
	Service string
	State   string
	Link    string
	Address string
}

type sessionStatus struct {
	dir, file string
	row       sessionSnapshot
	done      chan struct{}
}

func sessionStatusDir() (string, error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(cache, "smooth", "sessions"), nil
}

func startSessionStatus(dir string, id sessionID, role, service string) *sessionStatus {
	if dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		log.Printf("session status: %v", err)
		return nil
	}
	key := hex.EncodeToString(id[:])
	s := &sessionStatus{
		dir:  dir,
		file: filepath.Join(dir, role+"-"+key+".json"),
		row:  sessionSnapshot{ID: key, Role: role, Service: service},
		done: make(chan struct{}),
	}
	s.update("connecting", path{})
	go s.keepAlive()
	return s
}

func (s *sessionStatus) update(state string, route path) {
	if s == nil {
		return
	}
	s.row.State, s.row.Link, s.row.Address = state, route.kind, route.address
	data, err := json.Marshal(s.row)
	if err == nil {
		err = writePrivateFile(s.dir, s.file, data)
	}
	if err != nil {
		log.Printf("session status: %v", err)
	}
}

func (s *sessionStatus) keepAlive() {
	ticker := time.NewTicker(statusHeartbeat)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case now := <-ticker.C:
			// Refresh liveness without rewriting the snapshot.
			os.Chtimes(s.file, now, now)
		}
	}
}

func (s *sessionStatus) close() {
	if s != nil {
		close(s.done)
		os.Remove(s.file)
	}
}

func readSessionSnapshot(file string, now time.Time) (sessionSnapshot, bool) {
	f, err := os.Open(file)
	if err != nil {
		return sessionSnapshot{}, false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || now.Sub(info.ModTime()) > statusLifetime {
		return sessionSnapshot{}, false
	}
	var row sessionSnapshot
	if err := json.NewDecoder(io.LimitReader(f, 4096)).Decode(&row); err != nil {
		return sessionSnapshot{}, false
	}
	if row.Role == "" {
		row.Role = clientRole
	}
	return row, len(row.ID) >= 12 && (row.Role == hostRole || row.Role == clientRole)
}

type aliasSnapshot struct {
	Hostname  string   `json:"Hostname,omitempty"`
	Hostnames []string `json:"Hostnames,omitempty"`
	Loopback  string   `json:"Loopback"`
	Mode      string   `json:"Mode"`
}

type aliasStatus struct {
	dir, file string
	done      chan struct{}
}

func startAliasStatus(dir string, hostnames []string, loopback, mode string) *aliasStatus {
	var clean []string
	for _, h := range hostnames {
		if h != "" {
			clean = append(clean, h)
		}
	}
	if dir == "" || len(clean) == 0 {
		return nil
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil
	}
	file := filepath.Join(dir, "alias.json")
	data, err := json.Marshal(aliasSnapshot{Hostname: clean[0], Hostnames: clean, Loopback: loopback, Mode: mode})
	if err != nil {
		return nil
	}
	if err := writePrivateFile(dir, file, data); err != nil {
		return nil
	}
	s := &aliasStatus{dir: dir, file: file, done: make(chan struct{})}
	go func() {
		ticker := time.NewTicker(statusHeartbeat)
		defer ticker.Stop()
		for {
			select {
			case <-s.done:
				return
			case now := <-ticker.C:
				os.Chtimes(s.file, now, now)
			}
		}
	}()
	return s
}

func (s *aliasStatus) close() {
	if s != nil {
		close(s.done)
		os.Remove(s.file)
	}
}

func readAliasSnapshot(dir string, now time.Time) (aliasSnapshot, bool) {
	file := filepath.Join(dir, "alias.json")
	f, err := os.Open(file)
	if err != nil {
		return aliasSnapshot{}, false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || now.Sub(info.ModTime()) > statusLifetime {
		return aliasSnapshot{}, false
	}
	var snap aliasSnapshot
	if err := json.NewDecoder(io.LimitReader(f, 4096)).Decode(&snap); err != nil {
		return aliasSnapshot{}, false
	}
	if len(snap.Hostnames) == 0 && snap.Hostname != "" {
		snap.Hostnames = []string{snap.Hostname}
	}
	return snap, len(snap.Hostnames) > 0 && snap.Loopback != ""
}

func printSessionStatus(out io.Writer, dir string) error {
	now := time.Now()
	if snap, ok := readAliasSnapshot(dir, now); ok {
		mode := snap.Mode
		if mode == "" {
			mode = "transparent"
		}
		if _, err := fmt.Fprintf(out, "Alias: %s -> %s (%s)\n", strings.Join(snap.Hostnames, ", "), snap.Loopback, mode); err != nil {
			return err
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var rows []sessionSnapshot
	hostCount := 0
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".json") || entry.Name() == "alias.json" {
			continue
		}
		if row, ok := readSessionSnapshot(filepath.Join(dir, entry.Name()), now); ok {
			rows = append(rows, row)
			if row.Role == hostRole {
				hostCount++
			}
		}
	}
	if _, err := fmt.Fprintf(out, "Sessions: %d (host: %d, client: %d)\n", len(rows), hostCount, len(rows)-hostCount); err != nil || len(rows) == 0 {
		return err
	}

	table := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "ID\tROLE\tPORT\tSTATE\tLINK\tPEER")
	for _, row := range rows {
		if row.Link == "" {
			row.Link, row.Address = "-", "-"
		}
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\n", row.ID[:12], row.Role, row.Service, row.State, row.Link, row.Address)
	}
	return table.Flush()
}
