package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	installedCommand         = "/usr/local/bin/smooth"
	installedHostCredentials = "/Library/Application Support/Smooth/.host"
)

func installedClientCredentials(home string) string {
	return filepath.Join(home, "Library", "Application Support", "Smooth", clientDirName)
}

func installedCredentials(role string) string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	if role == hostRole {
		return installedHostCredentials
	}
	if home, err := os.UserHomeDir(); err == nil {
		return installedClientCredentials(home)
	}
	return ""
}

type autostartConfig struct {
	role, account, home      string
	binary, credentials, log string
	app                      string
	label, domain, plist     string
	uid, gid                 int
}

func chooseAutostart(reader *bufio.Reader, title, first, second string) (string, error) {
	fmt.Fprintf(os.Stderr, "%s\n  1) %s\n  2) %s\n> ", title, first, second)
	answer, err := reader.ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && answer != "") {
		return "", err
	}
	switch strings.TrimSpace(answer) {
	case "1", first:
		return first, nil
	case "2", second:
		return second, nil
	default:
		return "", errors.New("choose 1 or 2")
	}
}

func runInstall(ctx context.Context, args []string) error {
	usage := func() {
		fmt.Fprintln(os.Stderr, "Usage: install [host|client] [-dir credentials]\n       install disable <host|client>")
		fmt.Fprintln(os.Stderr, "Without arguments, choose the action and role in the terminal.")
		fmt.Fprintln(os.Stderr, "Client option: -signing-identity NAME (defaults to ad hoc signing).")
		fmt.Fprintln(os.Stderr, "On macOS, host starts at boot and client starts at login. Installing the global smooth command requires administrator access.")
	}
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		usage()
		return nil
	}
	if runtime.GOOS != "darwin" {
		return errors.New("install is available on macOS")
	}
	if len(args) == 1 && args[0] == "--copy-command" {
		if os.Geteuid() != 0 {
			return errors.New("installing the smooth command requires administrator access")
		}
		return installGlobalCommand(ctx)
	}
	if len(args) == 0 {
		reader := bufio.NewReader(os.Stdin)
		action, err := chooseAutostart(reader, "Autostart action:", "enable", "disable")
		if err != nil {
			return err
		}
		role, err := chooseAutostart(reader, "Smooth role:", hostRole, clientRole)
		if err != nil {
			return err
		}
		args = []string{action, role}
	}
	if args[0] == hostRole || args[0] == clientRole {
		args = append([]string{"enable"}, args...)
	}
	if len(args) < 2 || (args[0] != "enable" && args[0] != "disable") ||
		(args[1] != hostRole && args[1] != clientRole) {
		return errors.New("use install host|client or install disable host|client; see install -h")
	}
	action, role := args[0], args[1]
	defaultDir := clientDirName
	if role == hostRole {
		defaultDir = hostDirName
	}
	source := defaultDir
	signingIdentity := "-"
	flags := flag.NewFlagSet("install "+action+" "+role, flag.ContinueOnError)
	flags.Usage = usage
	if action == "enable" {
		flags.StringVar(&source, "dir", defaultDir, "credential directory to install")
		if role == clientRole {
			flags.StringVar(&signingIdentity, "signing-identity", "-", "macOS codesigning identity")
		}
	}
	if err := flags.Parse(args[2:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected install arguments")
	}

	if role == hostRole && os.Geteuid() != 0 {
		return sudoInstall(ctx, args...)
	}
	config, err := newAutostartConfig(ctx, role)
	if err != nil {
		return err
	}
	if action == "disable" {
		return config.disable(ctx)
	}
	dirSpecified := false
	flags.Visit(func(f *flag.Flag) { dirSpecified = dirSpecified || f.Name == "dir" })
	if !dirSpecified {
		if _, err := os.Stat(source); errors.Is(err, os.ErrNotExist) {
			source = config.credentials
		}
	}
	if role == clientRole && strings.TrimSpace(signingIdentity) == "" {
		return errors.New("signing identity must not be empty")
	}
	return config.enable(ctx, source, signingIdentity)
}

func sudoInstall(ctx context.Context, args ...string) error {
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/sudo", append([]string{binary, "install"}, args...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

func newAutostartConfig(ctx context.Context, role string) (autostartConfig, error) {
	if role == clientRole {
		if os.Geteuid() == 0 {
			return autostartConfig{}, errors.New("configure client autostart without sudo")
		}
		home, err := os.UserHomeDir()
		if err != nil {
			return autostartConfig{}, err
		}
		label := clientBundleID
		app := filepath.Join(home, "Applications", clientAppName)
		return autostartConfig{
			role: role, home: home, binary: clientAppExecutable(app), app: app,
			credentials: installedClientCredentials(home), log: filepath.Join(home, "Library", "Logs", "Smooth", "client.log"),
			label: label, domain: "gui/" + strconv.Itoa(os.Getuid()),
			plist: filepath.Join(home, "Library", "LaunchAgents", label+".plist"),
			uid:   -1, gid: -1,
		}, nil
	}
	account := os.Getenv("SUDO_USER")
	uid, uidErr := strconv.Atoi(os.Getenv("SUDO_UID"))
	gid, gidErr := strconv.Atoi(os.Getenv("SUDO_GID"))
	if account == "" || uidErr != nil || gidErr != nil || uid <= 0 || gid < 0 {
		return autostartConfig{}, errors.New("configure host autostart using sudo from your macOS account")
	}
	result, err := exec.CommandContext(ctx, "/usr/bin/dscl", ".", "-read", "/Users/"+account, "NFSHomeDirectory").Output()
	if err != nil {
		return autostartConfig{}, fmt.Errorf("read home directory for %s: %w", account, err)
	}
	home := strings.TrimSpace(strings.TrimPrefix(string(result), "NFSHomeDirectory:"))
	if !filepath.IsAbs(home) {
		return autostartConfig{}, errors.New("macOS account must have an absolute home directory")
	}
	return autostartConfig{
		role: role, account: account, home: home, binary: installedCommand,
		credentials: installedHostCredentials, log: "/Library/Logs/Smooth/host.log",
		label: "local.smooth.host", domain: "system",
		plist: "/Library/LaunchDaemons/local.smooth.host.plist", uid: uid, gid: gid,
	}, nil
}

func (c autostartConfig) service() string {
	return c.domain + "/" + c.label
}

func launchctl(ctx context.Context, args ...string) error {
	output, err := exec.CommandContext(ctx, "/bin/launchctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("launchctl %s: %w: %s", args[0], err, strings.TrimSpace(string(output)))
	}
	return nil
}

func (c autostartConfig) plistContents() []byte {
	var b bytes.Buffer
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\n")
	tag := func(value string) {
		b.WriteString("<string>")
		xml.EscapeText(&b, []byte(value))
		b.WriteString("</string>\n")
	}
	value := func(key, text string) {
		fmt.Fprintf(&b, "<key>%s</key>", key)
		tag(text)
	}
	value("Label", c.label)
	if c.role == clientRole {
		b.WriteString("<key>AssociatedBundleIdentifiers</key><array>\n")
		tag(clientBundleID)
		b.WriteString("</array>\n")
	}
	if c.account != "" {
		value("UserName", c.account)
	}
	b.WriteString("<key>ProgramArguments</key><array>\n")
	for _, arg := range []string{c.binary, c.role, "-dir", c.credentials} {
		tag(arg)
	}
	if c.role == clientRole {
		tag("-request-local-network")
	}
	b.WriteString("</array>\n<key>RunAtLoad</key><true/>\n<key>EnvironmentVariables</key><dict>\n")
	value("HOME", c.home)
	value("PATH", "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin")
	b.WriteString("</dict>\n")
	value("StandardOutPath", c.log)
	value("StandardErrorPath", c.log)
	b.WriteString("</dict></plist>\n")
	return b.Bytes()
}

func installFile(target string, mode os.FileMode, uid, gid int, contents io.Reader) error {
	tmp, err := os.CreateTemp(filepath.Dir(target), ".smooth-install-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err := io.Copy(tmp, contents); err != nil {
		return err
	}
	if uid >= 0 {
		if err := tmp.Chown(uid, gid); err != nil {
			return err
		}
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), target)
}

func copyInstalledFile(src, target string, mode os.FileMode, uid, gid int) error {
	srcFile, err := os.Open(src)
	if err != nil {
		return err
	}
	defer srcFile.Close()
	return installFile(target, mode, uid, gid, srcFile)
}

func installGlobalCommand(ctx context.Context) error {
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	current, err := os.ReadFile(binary)
	if err != nil {
		return err
	}
	if info, err := os.Lstat(installedCommand); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
		if existing, err := os.ReadFile(installedCommand); err == nil && bytes.Equal(existing, current) {
			return nil
		}
	}
	if os.Geteuid() != 0 {
		if err := sudoInstall(ctx, "--copy-command"); err != nil {
			return fmt.Errorf("install %s: %w", installedCommand, err)
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(installedCommand), 0755); err != nil {
		return err
	}
	return installFile(installedCommand, 0755, 0, 0, bytes.NewReader(current))
}

func (c autostartConfig) enable(ctx context.Context, source, signingIdentity string) error {
	if _, err := tlsConfig(source, c.role == hostRole); err != nil {
		return fmt.Errorf("read credentials from %s: %w", source, err)
	}
	if err := installGlobalCommand(ctx); err != nil {
		return err
	}
	if c.role == clientRole {
		if err := installClientApp(ctx, c.app, signingIdentity); err != nil {
			return err
		}
	}
	for _, dir := range []string{filepath.Dir(c.credentials), filepath.Dir(c.plist)} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	for _, dir := range []string{c.credentials, filepath.Dir(c.log)} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		if err := os.Chmod(dir, 0700); err != nil {
			return err
		}
		if c.uid >= 0 {
			if err := os.Chown(dir, c.uid, c.gid); err != nil {
				return err
			}
		}
	}
	for _, name := range []string{"cert.pem", "key.pem", "peer.pem"} {
		if err := copyInstalledFile(filepath.Join(source, name), filepath.Join(c.credentials, name), 0600, c.uid, c.gid); err != nil {
			return err
		}
	}
	if c.role == clientRole {
		for _, name := range []string{tailscaleFile, openVPNFile} {
			target := filepath.Join(c.credentials, name)
			err := copyInstalledFile(filepath.Join(source, name), target, 0600, c.uid, c.gid)
			if errors.Is(err, os.ErrNotExist) {
				err = os.Remove(target)
			}
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	if err := installFile(c.plist, 0644, -1, -1, bytes.NewReader(c.plistContents())); err != nil {
		return err
	}
	if err := launchctl(ctx, "enable", c.service()); err != nil {
		return err
	}
	replacing := launchctl(ctx, "print", c.service()) == nil
	if replacing {
		if err := launchctl(ctx, "bootout", c.service()); err != nil {
			return err
		}
		if err := c.waitForPorts(ctx); err != nil {
			return err
		}
	} else if c.portsInUse(ctx) {
		next := "at the next login"
		if c.role == hostRole {
			next = "at the next boot"
		}
		fmt.Printf("Autostart enabled for %s. Ports are occupied, so the job will start %s.\n", c.role, next)
		return nil
	}
	if err := launchctl(ctx, "bootstrap", c.domain, c.plist); err != nil {
		return err
	}
	if replacing {
		fmt.Printf("Updated and restarted the %s service.\n", c.role)
	} else {
		fmt.Printf("Autostart enabled for %s.\n", c.role)
	}
	return nil
}

func (c autostartConfig) waitForPorts(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for c.portsInUse(ctx) {
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s ports are still in use after stopping the service: %w", c.role, ctx.Err())
		case <-ticker.C:
		}
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("wait for %s ports: %w", c.role, err)
	}
	return nil
}

func (c autostartConfig) portsInUse(ctx context.Context) bool {
	check := func(port string, tcp bool) bool {
		args := []string{"-nP", "-iUDP:" + port}
		if tcp {
			args = []string{"-nP", "-iTCP:" + port, "-sTCP:LISTEN"}
		}
		return exec.CommandContext(ctx, "/usr/sbin/lsof", args...).Run() == nil
	}
	if c.role == hostRole {
		return check(gatewayPort, true) || check(discoveryPort, false)
	}
	return check("2222", true) || check("2223", true)
}

func (c autostartConfig) disable(ctx context.Context) error {
	if err := launchctl(ctx, "disable", c.service()); err != nil {
		return err
	}
	if launchctl(ctx, "print", c.service()) == nil {
		if err := launchctl(ctx, "bootout", c.service()); err != nil {
			return err
		}
	}
	fmt.Printf("Autostart disabled for %s.\n", c.role)
	return nil
}
