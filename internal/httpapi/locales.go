package httpapi

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

const defaultLocale = "en-US"
const maxLocaleBytes = 1 << 20

var localeCode = regexp.MustCompile(`^[a-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$`)
var localePlaceholder = regexp.MustCompile(`\{[0-9]+\}`)

type localePack struct {
	Locale    string            `json:"locale"`
	Name      string            `json:"name"`
	Direction string            `json:"direction"`
	Messages  map[string]string `json:"messages"`
}

type localeInfo struct {
	Locale    string `json:"locale"`
	Name      string `json:"name"`
	Direction string `json:"direction"`
}

func (a *API) localeDirectory() string {
	return filepath.Join(filepath.Dir(a.settingsPath), "locales")
}

func validLocalePack(data []byte, code string, reference map[string]string) (localePack, bool) {
	var pack localePack
	if len(data) > maxLocaleBytes || json.Unmarshal(data, &pack) != nil ||
		pack.Locale != code || !localeCode.MatchString(code) ||
		strings.TrimSpace(pack.Name) == "" || len(pack.Name) > 100 ||
		pack.Messages == nil {
		return pack, false
	}
	if pack.Direction == "" {
		pack.Direction = "ltr"
	}
	if pack.Direction != "ltr" && pack.Direction != "rtl" {
		return pack, false
	}
	for source, translated := range pack.Messages {
		if _, known := reference[source]; !known {
			return pack, false
		}
		if strings.TrimSpace(source) == "" || strings.TrimSpace(translated) == "" ||
			len(source) > 8192 || len(translated) > 8192 ||
			!samePlaceholders(source, translated) {
			return pack, false
		}
	}
	return pack, true
}

func samePlaceholders(source, translated string) bool {
	a := localePlaceholder.FindAllString(source, -1)
	b := localePlaceholder.FindAllString(translated, -1)
	sort.Strings(a)
	sort.Strings(b)
	return strings.Join(a, ",") == strings.Join(b, ",")
}

var (
	builtinLocaleOnce  sync.Once
	builtinLocaleRef   map[string]string
	builtinLocalePacks map[string]localePack

	localeCacheMu    sync.RWMutex
	localeCacheDir   string
	localeCacheStamp string
	localeCachePacks map[string]localePack
)

func loadBuiltinLocales() (map[string]string, map[string]localePack) {
	builtinLocaleOnce.Do(func() {
		packs := make(map[string]localePack)
		data, _ := assets.ReadFile("static/locales/" + defaultLocale + ".json")
		var reference localePack
		if json.Unmarshal(data, &reference) != nil {
			builtinLocalePacks = packs
			return
		}
		builtinLocaleRef = reference.Messages
		entries, _ := assets.ReadDir("static/locales")
		for _, entry := range entries {
			code := strings.TrimSuffix(entry.Name(), ".json")
			data, _ := assets.ReadFile("static/locales/" + entry.Name())
			if pack, ok := validLocalePack(data, code, reference.Messages); ok {
				packs[code] = pack
			}
		}
		builtinLocalePacks = packs
	})
	return builtinLocaleRef, builtinLocalePacks
}

func clonePacks(src map[string]localePack) map[string]localePack {
	out := make(map[string]localePack, len(src))
	for k, v := range src {
		msgs := make(map[string]string, len(v.Messages))
		for mk, mv := range v.Messages {
			msgs[mk] = mv
		}
		v.Messages = msgs
		out[k] = v
	}
	return out
}

// Open the directory and files without following symlinks. openat pins reads
// to that directory even if a pack is renamed while requests are in flight.
func (a *API) localePacks() map[string]localePack {
	reference, builtin := loadBuiltinLocales()
	if len(builtin) == 0 {
		return map[string]localePack{}
	}
	dirPath := a.localeDirectory()
	fd, err := unix.Open(dirPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return builtin
	}
	dir := os.NewFile(uintptr(fd), "locales")
	defer dir.Close()
	dirInfo, statErr := dir.Stat()
	files, readErr := dir.ReadDir(-1)
	if statErr != nil || readErr != nil {
		return builtin
	}
	var stampBuilder strings.Builder
	fmt.Fprintf(&stampBuilder, "%d:", dirInfo.ModTime().UnixNano())
	for _, file := range files {
		if !strings.HasSuffix(file.Name(), ".json") {
			continue
		}
		if info, err := file.Info(); err == nil {
			fmt.Fprintf(&stampBuilder, "%s:%d:%d;", file.Name(), info.Size(), info.ModTime().UnixNano())
		}
	}
	stamp := stampBuilder.String()
	localeCacheMu.RLock()
	if localeCacheDir == dirPath && localeCacheStamp == stamp && localeCachePacks != nil {
		cached := localeCachePacks
		localeCacheMu.RUnlock()
		return cached
	}
	localeCacheMu.RUnlock()

	packs := clonePacks(builtin)
	for _, file := range files {
		if !strings.HasSuffix(file.Name(), ".json") {
			continue
		}
		code := strings.TrimSuffix(file.Name(), ".json")
		if !localeCode.MatchString(code) {
			continue
		}
		packFD, err := unix.Openat(fd, file.Name(), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		f := os.NewFile(uintptr(packFD), file.Name())
		info, statErr := f.Stat()
		var data []byte
		if statErr == nil && info.Mode().IsRegular() && info.Size() <= maxLocaleBytes {
			data, _ = io.ReadAll(io.LimitReader(f, maxLocaleBytes+1))
		}
		f.Close()
		if pack, ok := validLocalePack(data, code, reference); ok {
			if existing, exists := packs[code]; exists {
				for key, value := range pack.Messages {
					existing.Messages[key] = value
				}
				pack.Messages = existing.Messages
			}
			packs[code] = pack
		}
	}
	localeCacheMu.Lock()
	localeCacheDir = dirPath
	localeCacheStamp = stamp
	localeCachePacks = packs
	localeCacheMu.Unlock()
	return packs
}

func (a *API) listLocales(w http.ResponseWriter, _ *http.Request) {
	packs := a.localePacks()
	list := make([]localeInfo, 0, len(packs))
	for _, pack := range packs {
		list = append(list, localeInfo{pack.Locale, pack.Name, pack.Direction})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Locale == defaultLocale || list[j].Locale == defaultLocale {
			return list[i].Locale == defaultLocale
		}
		return list[i].Locale < list[j].Locale
	})
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, struct {
		Default string       `json:"default"`
		Locales []localeInfo `json:"locales"`
	}{defaultLocale, list})
}

func (a *API) getLocale(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	code := r.PathValue("locale")
	if !localeCode.MatchString(code) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "language pack not found")
		return
	}
	packs := a.localePacks()
	pack, found := packs[code]
	if !found {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "language pack not found")
		return
	}
	messages := make(map[string]string, len(packs[defaultLocale].Messages))
	for key, value := range packs[defaultLocale].Messages {
		messages[key] = value
	}
	for key, value := range pack.Messages {
		messages[key] = value
	}
	pack.Messages = messages
	writeJSON(w, http.StatusOK, pack)
}
