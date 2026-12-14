package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// keyFile is control.json next to the inventory. The key is written 0600 and
// is never part of an inventory bundle.
type keyFile struct {
	Key string `json:"key"`
}

// LoadKeyFile returns the stored control key, or "" when the file is absent
// or holds no key. The file must be mode 0600 or stricter.
func LoadKeyFile(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", nil
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("control: read key file: %w", err)
	}
	defer file.Close()
	// Same rule as the inventory, passwd.json and reporter.json: a secret
	// readable by anyone else is refused rather than trusted. The mode is
	// checked on the opened file, so it is the file that is then read.
	info, err := file.Stat()
	if err != nil {
		return "", fmt.Errorf("control: stat key file: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("control: %s must not be readable by group or others (mode %04o)", path, info.Mode().Perm())
	}
	raw, err := io.ReadAll(io.LimitReader(file, 1<<16))
	if err != nil {
		return "", fmt.Errorf("control: read key file: %w", err)
	}
	var f keyFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return "", fmt.Errorf("control: parse key file: %w", err)
	}
	return strings.TrimSpace(f.Key), nil
}

// SaveKeyFile writes the control key atomically with mode 0600.
func SaveKeyFile(path, key string) error {
	key = strings.TrimSpace(key)
	if !strings.HasPrefix(key, "diyo_") {
		return errors.New("control: key does not look like a control key (expected diyo_<id>_<secret>)")
	}
	if strings.TrimSpace(path) == "" {
		return errors.New("control: key file path is empty")
	}
	data, err := json.Marshal(keyFile{Key: key})
	if err != nil {
		return fmt.Errorf("control: encode key file: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("control: create key dir: %w", err)
	}
	f, err := os.CreateTemp(dir, ".control-*")
	if err != nil {
		return fmt.Errorf("control: create key file: %w", err)
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return fmt.Errorf("control: key file mode: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("control: write key file: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("control: sync key file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("control: close key file: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("control: install key file: %w", err)
	}
	return nil
}

// ClearKeyFile removes the stored control key. It is idempotent.
func ClearKeyFile(path string) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("control: remove key file: %w", err)
	}
	return nil
}
