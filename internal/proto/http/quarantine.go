package httpproto

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const maxSingleUploadBytes = 10 << 20 // 10 MiB hard cap per upload

type uploadedItem struct {
	filename string
	data     []byte
}

// readUploadItems safely reads POST/PUT bodies bounded by maxSingleUploadBytes.
// Multipart bodies are streamed directly in memory without ever writing temp files.
func readUploadItems(r *http.Request) ([]uploadedItem, []byte, error) {
	if r.Body == nil {
		return nil, nil, nil
	}
	ct := r.Header.Get("Content-Type")
	mediaType, params, err := mime.ParseMediaType(ct)
	if err == nil && strings.HasPrefix(strings.ToLower(mediaType), "multipart/") {
		boundary := params["boundary"]
		if boundary != "" {
			mr := multipart.NewReader(io.LimitReader(r.Body, maxSingleUploadBytes+1), boundary)
			var items []uploadedItem
			var total int64
			var preview []byte
			for {
				part, pErr := mr.NextPart()
				if errors.Is(pErr, io.EOF) {
					break
				}
				if pErr != nil {
					break
				}
				rem := maxSingleUploadBytes - total
				if rem <= 0 {
					_ = part.Close()
					break
				}
				data, _ := io.ReadAll(io.LimitReader(part, rem))
				_ = part.Close()
				total += int64(len(data))
				if len(preview) < 4096 && len(data) > 0 {
					take := 4096 - len(preview)
					if take > len(data) {
						take = len(data)
					}
					preview = append(preview, data[:take]...)
				}
				fname := sanitizeFilename(part.FileName())
				if fname == "" {
					fname = sanitizeFilename(part.FormName())
				}
				if fname == "" {
					fname = "part.bin"
				}
				if len(data) > 0 {
					items = append(items, uploadedItem{
						filename: fname,
						data:     data,
					})
				}
			}
			return items, preview, nil
		}
	}

	raw, err := io.ReadAll(io.LimitReader(r.Body, maxSingleUploadBytes))
	if err != nil {
		return nil, nil, err
	}
	if len(raw) == 0 {
		return nil, nil, nil
	}
	preview := raw
	if len(preview) > 4096 {
		preview = preview[:4096]
	}
	fname := sanitizeFilename(path.Base(r.URL.Path))
	if fname == "" || fname == "." || fname == "/" {
		fname = "upload.bin"
	}
	return []uploadedItem{{filename: fname, data: raw}}, preview, nil
}

func sanitizeFilename(name string) string {
	name = strings.TrimSpace(name)
	name = strings.ReplaceAll(name, "\\", "/")
	base := path.Base(name)
	if base == "." || base == "/" || base == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(base))
	for i := 0; i < len(base) && b.Len() < 128; i++ {
		c := base[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if ok {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

type quarantineResult struct {
	sha256        string
	sizeBytes     int64
	filename      string
	quarantined   bool
	droppedReason string
}

// quarantineItem writes data to <data_dir>/quarantine/<sha256> with mode 0400,
// enforcing Retention.MaxQuarantineMB. Never executes or unpacks content.
func (m *Module) quarantineItem(item uploadedItem) quarantineResult {
	sum := sha256.Sum256(item.data)
	sumHex := hex.EncodeToString(sum[:])
	res := quarantineResult{
		sha256:    sumHex,
		sizeBytes: int64(len(item.data)),
		filename:  item.filename,
	}

	dataDir := ""
	maxMB := 256
	if m.deps.Cfg != nil {
		dataDir = strings.TrimSpace(m.deps.Cfg.DataDir)
		if m.deps.Cfg.Retention.MaxQuarantineMB > 0 {
			maxMB = m.deps.Cfg.Retention.MaxQuarantineMB
		}
	}
	if dataDir == "" {
		res.droppedReason = "no_data_dir"
		return res
	}
	maxBytes := int64(maxMB) * 1024 * 1024

	m.qMu.Lock()
	defer m.qMu.Unlock()

	qDir := filepath.Join(dataDir, "quarantine")
	if err := os.MkdirAll(qDir, 0o700); err != nil {
		res.droppedReason = "mkdir_failed"
		return res
	}

	dst := filepath.Join(qDir, sumHex)
	// Deduplicate if already quarantined.
	if st, err := os.Stat(dst); err == nil && !st.IsDir() {
		res.quarantined = true
		return res
	}

	curSize := dirSizeBytes(qDir)
	if curSize+res.sizeBytes > maxBytes {
		res.droppedReason = "quarantine_full"
		return res
	}

	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o400)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			res.quarantined = true
			return res
		}
		res.droppedReason = "open_failed"
		return res
	}
	_, wErr := f.Write(item.data)
	cErr := f.Close()
	if wErr != nil || cErr != nil {
		_ = os.Remove(dst)
		res.droppedReason = "write_failed"
		return res
	}
	_ = os.Chmod(dst, 0o400)
	res.quarantined = true
	return res
}

func dirSizeBytes(dir string) int64 {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	var total int64
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		total += info.Size()
	}
	return total
}
