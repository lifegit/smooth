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
)

const (
	hostRole   = "host"
	clientRole = "client"
)

type sessionSnapshot struct {
	PID     int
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
		row:  sessionSnapshot{PID: os.Getpid(), ID: key, Role: role, Service: service},
	}
	s.update("connecting", path{})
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

func (s *sessionStatus) close() {
	if s != nil {
		os.Remove(s.file)
	}
}

func readSessionSnapshot(file string) (sessionSnapshot, bool) {
	f, err := os.Open(file)
	if err != nil {
		return sessionSnapshot{}, false
	}
	defer f.Close()
	var row sessionSnapshot
	if err := json.NewDecoder(io.LimitReader(f, 4096)).Decode(&row); err != nil {
		return sessionSnapshot{}, false
	}
	if !processAlive(row.PID) {
		_ = os.Remove(file)
		return sessionSnapshot{}, false
	}
	if row.Role == "" {
		row.Role = clientRole
	}
	return row, len(row.ID) >= 12 && (row.Role == hostRole || row.Role == clientRole)
}

type aliasSnapshot struct {
	PID      int
	Hostname string
	Loopback string
	Mode     string
}

type aliasStatus struct {
	file string
}

func startAliasStatus(dir, hostname, loopback, mode string) *aliasStatus {
	if dir == "" || hostname == "" || loopback == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil
	}
	file := filepath.Join(dir, "alias-"+loopback+".json")
	data, err := json.Marshal(aliasSnapshot{PID: os.Getpid(), Hostname: hostname, Loopback: loopback, Mode: mode})
	if err != nil {
		return nil
	}
	if err := writePrivateFile(dir, file, data); err != nil {
		return nil
	}
	return &aliasStatus{file: file}
}

func (s *aliasStatus) close() {
	if s != nil {
		os.Remove(s.file)
	}
}

func readAliasSnapshots(dir string) []aliasSnapshot {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var snaps []aliasSnapshot
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() || !strings.HasSuffix(name, ".json") {
			continue
		}
		if name != "alias.json" && !strings.HasPrefix(name, "alias-") {
			continue
		}
		file := filepath.Join(dir, name)
		f, err := os.Open(file)
		if err != nil {
			continue
		}
		var snap aliasSnapshot
		decErr := json.NewDecoder(io.LimitReader(f, 4096)).Decode(&snap)
		f.Close()
		if decErr != nil {
			continue
		}
		if !processAlive(snap.PID) {
			_ = os.Remove(file)
			continue
		}
		if snap.Hostname != "" && snap.Loopback != "" {
			snaps = append(snaps, snap)
		}
	}
	return snaps
}

func printSessionStatus(out io.Writer, dir string) error {
	for _, snap := range readAliasSnapshots(dir) {
		mode := snap.Mode
		if mode == "" {
			mode = "transparent"
		}
		if _, err := fmt.Fprintf(out, "Host: %s -> %s (%s)\n", snap.Hostname, snap.Loopback, mode); err != nil {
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
		name := entry.Name()
		if !entry.Type().IsRegular() || !strings.HasSuffix(name, ".json") || name == "alias.json" || strings.HasPrefix(name, "alias-") {
			continue
		}
		if row, ok := readSessionSnapshot(filepath.Join(dir, name)); ok {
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
