package main

import (
	"fmt"
	"log"
	"os"
	"strings"
	"sync/atomic"
)

type logLevel int32

const (
	levelDebug logLevel = iota
	levelInfo
	levelWarn
	levelError
)

var currentLogLevel atomic.Int32

func init() {
	currentLogLevel.Store(int32(levelInfo))
	if env := strings.TrimSpace(os.Getenv("SMOOTH_LOG_LEVEL")); env != "" {
		_ = setLogLevel(env)
	}
}

func parseLogLevel(raw string) (logLevel, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return levelDebug, nil
	case "info", "":
		return levelInfo, nil
	case "warn", "warning":
		return levelWarn, nil
	case "error":
		return levelError, nil
	default:
		return levelInfo, fmt.Errorf("unknown log level %q (use debug, info, warn or error)", raw)
	}
}

func setLogLevel(raw string) error {
	lv, err := parseLogLevel(raw)
	if err != nil {
		return err
	}
	currentLogLevel.Store(int32(lv))
	return nil
}

func isDebugEnabled() bool {
	return logLevel(currentLogLevel.Load()) <= levelDebug
}

func logf(lv logLevel, tag, format string, args ...any) {
	if logLevel(currentLogLevel.Load()) > lv {
		return
	}
	log.Printf("["+tag+"] "+format, args...)
}

func logDebug(format string, args ...any) { logf(levelDebug, "DEBUG", format, args...) }
func logInfo(format string, args ...any)  { logf(levelInfo, "INFO", format, args...) }
func logWarn(format string, args ...any)  { logf(levelWarn, "WARN", format, args...) }
func logError(format string, args ...any) { logf(levelError, "ERROR", format, args...) }

const maxLogFileBytes = 5 << 20 // 5 MiB

// rotateLogIfLarge rotates path -> path+".old" when it exceeds maxLogFileBytes.
func rotateLogIfLarge(path string) {
	if path == "" {
		return
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < maxLogFileBytes {
		return
	}
	_ = os.Rename(path, path+".old")
}
