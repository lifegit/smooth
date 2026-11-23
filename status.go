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

func printSessionStatus(out io.Writer, dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var rows []sessionSnapshot
	hostCount := 0
	now := time.Now()
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".json") {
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
	fmt.Fprintln(table, "ID\tROLE\tSERVICE\tSTATE\tLINK\tPEER")
	for _, row := range rows {
		if row.Link == "" {
			row.Link, row.Address = "-", "-"
		}
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\n", row.ID[:12], row.Role, row.Service, row.State, row.Link, row.Address)
	}
	return table.Flush()
}
