// Package store keeps uploaded captures and their analysis on disk, analyses
// them in the background, and deletes them when their time is over.
package store

import (
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"nakadi/internal/engine"
	"nakadi/internal/pcap"
	"nakadi/internal/query"
)

// States of a capture.
const (
	Waiting   = "waiting"
	Analysing = "analysing"
	Ready     = "ready"
	Failed    = "failed"
)

const (
	resultFile    = "result.gob.gz"
	resultVersion = 5 // older results are analysed again
	loadedMax     = 4 // analysed captures held in memory
)

// File is one uploaded file.
type File struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

// Info is what the list shows about a capture.
type Info struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Files    []File    `json:"files"`
	Size     int64     `json:"size"`
	Created  time.Time `json:"created"`
	Expires  time.Time `json:"expires"` // zero when it is kept
	Keep     bool      `json:"keep"`
	State    string    `json:"state"`
	Error    string    `json:"error,omitempty"`
	Progress float64   `json:"progress"`
	Original bool      `json:"original"` // the uploaded files are still here
	Version  int       `json:"version"`

	Packets    uint64            `json:"packets"`
	Bytes      uint64            `json:"bytes"`
	Conns      uint64            `json:"conns"`
	Paths      int               `json:"paths"`
	Hosts      int               `json:"hosts"`
	First      int64             `json:"first"` // milliseconds
	Last       int64             `json:"last"`
	CapturedOn string            `json:"capturedOn,omitempty"`
	Findings   int               `json:"findings"` // warnings and alerts
	Alerts     int               `json:"alerts"`
	Notes      []string          `json:"notes,omitempty"`
	NonIP      map[string]uint64 `json:"nonIP,omitempty"`
	Took       float64           `json:"took"` // seconds of analysis
}

type entry struct {
	Info
	cancel bool
	data   *engine.Dataset
	set    *query.Set // data with the user's names
	used   time.Time
	loadMu sync.Mutex
}

// Store owns the data directory.
type Store struct {
	dir       string
	keepFor   time.Duration // zero keeps everything
	keepFiles bool
	mu        sync.Mutex
	list      map[string]*entry
	queue     chan string
	names     *query.Names
	namesText string
}

// ErrNotFound means there is no such capture.
var ErrNotFound = errors.New("this capture does not exist any more")

// Open reads the data directory and starts the workers.
func Open(ctx context.Context, dir string, keepFor time.Duration, keepFiles bool) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dir, "captures"), 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, keepFor: keepFor, keepFiles: keepFiles, list: map[string]*entry{}, queue: make(chan string, 10000)}
	text, _ := os.ReadFile(filepath.Join(dir, "names.txt"))
	names, err := query.ParseNames(string(text))
	if err != nil {
		log.Printf("names.txt: %v", err)
		names, _ = query.ParseNames("")
	}
	s.names, s.namesText = names, string(text)
	dirs, err := os.ReadDir(filepath.Join(dir, "captures"))
	if err != nil {
		return nil, err
	}
	for _, d := range dirs {
		b, err := os.ReadFile(filepath.Join(dir, "captures", d.Name(), "info.json"))
		var in Info
		if err != nil || json.Unmarshal(b, &in) != nil || in.ID != d.Name() {
			os.RemoveAll(filepath.Join(dir, "captures", d.Name())) // an upload that never ended
			continue
		}
		e := &entry{Info: in}
		s.list[in.ID] = e
		if in.State == Waiting || in.State == Analysing || in.State == Ready && in.Version != resultVersion {
			if in.Original {
				e.State = Waiting
				s.queue <- in.ID
			} else if in.State != Ready {
				e.State, e.Error = Failed, "the analysis was interrupted and the original file is gone"
			}
		}
	}
	workers := max(1, min(runtime.NumCPU()/2, 4))
	for i := 0; i < workers; i++ {
		go s.work(ctx)
	}
	go s.clean(ctx)
	return s, nil
}

func (s *Store) path(id string, name ...string) string {
	return filepath.Join(append([]string{s.dir, "captures", id}, name...)...)
}

func newID() string {
	b := make([]byte, 10)
	rand.Read(b)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
}

// Upload receives the files of one capture.
type Upload struct {
	s     *Store
	id    string
	files []File
	limit int64
	size  int64
}

// ErrTooBig means the upload is over the limit.
var ErrTooBig = errors.New("the upload is larger than this server allows")

// NewUpload starts receiving. limit is in bytes; zero means no limit.
func (s *Store) NewUpload(limit int64) (*Upload, error) {
	u := &Upload{s: s, id: newID(), limit: limit}
	return u, os.MkdirAll(s.path(u.id), 0o700)
}

// Add stores one file.
func (u *Upload) Add(name string, r io.Reader) error {
	f, err := os.OpenFile(u.s.path(u.id, fmt.Sprintf("%d.pcap", len(u.files))), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if u.limit > 0 {
		r = io.LimitReader(r, u.limit-u.size+1)
	}
	n, err := io.CopyBuffer(f, r, make([]byte, 1<<20))
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	u.size += n
	if u.limit > 0 && u.size > u.limit {
		return ErrTooBig
	}
	u.files = append(u.files, File{cleanName(name), n})
	return nil
}

// Abort forgets the upload.
func (u *Upload) Abort() { os.RemoveAll(u.s.path(u.id)) }

func cleanName(s string) string {
	s = strings.ReplaceAll(s, `\`, "/")
	s = s[strings.LastIndexByte(s, '/')+1:]
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 120 {
		s = string(r[:120])
	}
	if s == "" || s == "-" {
		return "capture.pcap"
	}
	return s
}

// Done checks the files, puts them in order of time and queues the analysis.
func (u *Upload) Done(name string) (Info, error) {
	if len(u.files) == 0 {
		return Info{}, errors.New("no file was sent")
	}
	type part struct {
		File
		at   int
		time int64
	}
	parts := make([]part, len(u.files))
	for i, f := range u.files {
		parts[i] = part{f, i, 0}
		r, err := os.Open(u.s.path(u.id, fmt.Sprintf("%d.pcap", i)))
		if err != nil {
			return Info{}, err
		}
		pr, err := pcap.NewReader(r)
		if err != nil {
			r.Close()
			if len(u.files) > 1 {
				err = fmt.Errorf("%s: %w", f.Name, err)
			}
			return Info{}, err
		}
		var p pcap.Packet
		if pr.Next(&p) == nil {
			parts[i].time = p.TS
		}
		r.Close()
	}
	sort.SliceStable(parts, func(i, j int) bool { return parts[i].time < parts[j].time })
	files := make([]File, len(parts))
	for i, p := range parts { // names first, so that no file replaces another
		if err := os.Rename(u.s.path(u.id, fmt.Sprintf("%d.pcap", p.at)), u.s.path(u.id, fmt.Sprintf("%d.tmp", i))); err != nil {
			return Info{}, err
		}
		files[i] = p.File
	}
	for i := range parts {
		if err := os.Rename(u.s.path(u.id, fmt.Sprintf("%d.tmp", i)), u.s.path(u.id, fmt.Sprintf("%d.pcap", i))); err != nil {
			return Info{}, err
		}
	}
	if name = cleanName(name); name == "capture.pcap" {
		name = files[0].Name
		if len(files) > 1 {
			name += fmt.Sprintf(" and %d more", len(files)-1)
		}
	}
	in := Info{ID: u.id, Name: name, Files: files, Size: u.size, Created: time.Now(), State: Waiting, Original: true}
	if u.s.keepFor > 0 {
		in.Expires = in.Created.Add(u.s.keepFor)
	}
	e := &entry{Info: in}
	if err := u.s.save(e); err != nil {
		return Info{}, err
	}
	u.s.mu.Lock()
	u.s.list[in.ID] = e
	u.s.mu.Unlock()
	u.s.queue <- in.ID
	return in, nil
}

// save writes info.json; the caller must not hold the lock on changing data.
func (s *Store) save(e *entry) error {
	b, err := json.MarshalIndent(&e.Info, "", " ")
	if err != nil {
		return err
	}
	tmp := s.path(e.ID, "info.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path(e.ID, "info.json"))
}

// List returns all captures, newest first.
func (s *Store) List() []Info {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Info, 0, len(s.list))
	for _, e := range s.list {
		out = append(out, e.Info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

// Get returns one capture.
func (s *Store) Get(id string) (Info, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.list[id]; e != nil {
		return e.Info, nil
	}
	return Info{}, ErrNotFound
}

// Change renames a capture or keeps it past its time.
func (s *Store) Change(id string, name *string, keep *bool) (Info, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.list[id]
	if e == nil {
		return Info{}, ErrNotFound
	}
	if name != nil && strings.TrimSpace(*name) != "" {
		e.Name = cleanName(strings.TrimSpace(*name))
	}
	if keep != nil {
		e.Keep = *keep
		e.Expires = time.Time{}
		if !e.Keep && s.keepFor > 0 {
			e.Expires = time.Now().Add(s.keepFor)
		}
	}
	return e.Info, s.save(e)
}

// Delete removes a capture with everything that belongs to it.
func (s *Store) Delete(id string) error {
	s.mu.Lock()
	e := s.list[id]
	if e != nil {
		e.cancel = true
		delete(s.list, id)
	}
	s.mu.Unlock()
	if e == nil {
		return ErrNotFound
	}
	// Windows refuses to delete a file that is still being read.
	var err error
	for i := 0; i < 20; i++ {
		if err = os.RemoveAll(s.path(id)); err == nil {
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return err
}

func (s *Store) clean(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		now := time.Now()
		for _, in := range s.List() {
			if !in.Keep && !in.Expires.IsZero() && now.After(in.Expires) {
				log.Printf("deleting %s, its time is over", in.Name)
				s.Delete(in.ID)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Store) work(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case id := <-s.queue:
			s.mu.Lock()
			e := s.list[id]
			if e != nil {
				e.State, e.Progress, e.Error = Analysing, 0, ""
			}
			s.mu.Unlock()
			if e != nil {
				s.analyse(e)
			}
		}
	}
}

// counter reports how much of the files has been read.
type counter struct {
	io.Reader
	n *int64
}

func (c counter) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	*c.n += int64(n)
	return n, err
}

func (s *Store) analyse(e *entry) {
	start := time.Now()
	fail := func(err error) {
		s.mu.Lock()
		e.State, e.Error = Failed, err.Error()
		gone := e.cancel
		s.mu.Unlock()
		if !gone {
			s.save(e)
		}
		log.Printf("%s: %v", e.Name, err)
	}
	defer func() {
		if x := recover(); x != nil { // a strange file must not stop the server
			log.Printf("analysis of %s stopped: %v\n%s", e.Name, x, debug.Stack())
			fail(errors.New("the analysis stopped on a packet it could not handle"))
		}
	}()
	var read int64
	eng := engine.New(engine.Options{Progress: func(uint64) bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		if e.Size > 0 {
			e.Progress = float64(read) / float64(e.Size)
		}
		return !e.cancel
	}})
	for i := range e.Files {
		f, err := os.Open(s.path(e.ID, fmt.Sprintf("%d.pcap", i)))
		if err == nil {
			err = eng.Read(counter{f, &read})
			f.Close()
		}
		if err != nil {
			if err != engine.ErrStopped {
				fail(err)
			}
			return
		}
	}
	d := eng.Finish()
	if d.Meta.Packets == 0 {
		fail(errors.New("there are no packets in this capture"))
		return
	}
	if len(d.Access) == 0 {
		fail(errors.New("there is no IP traffic in this capture"))
		return
	}
	if err := s.store(e, d); err != nil {
		fail(err)
		return
	}
	s.mu.Lock()
	in := &e.Info
	in.State, in.Progress, in.Version, in.Took = Ready, 1, resultVersion, time.Since(start).Seconds()
	in.Packets, in.Bytes, in.Conns, in.Paths = d.Meta.Packets, d.Meta.Bytes, d.Meta.Conns, len(d.Access)
	in.First, in.Last, in.CapturedOn, in.Findings, in.Alerts = d.Meta.First/1e6, d.Meta.Last/1e6, d.Meta.CapturedOn, 0, 0
	in.NonIP = d.Meta.NonIP
	seen := map[uint32]struct{}{}
	for i := range d.Access {
		seen[d.Access[i].Src], seen[d.Access[i].Dst] = struct{}{}, struct{}{}
	}
	in.Hosts = len(seen)
	for _, f := range d.Findings {
		if f.Severity >= engine.Warning {
			in.Findings++
		}
		if f.Severity == engine.Alert {
			in.Alerts++
		}
	}
	in.Notes = notes(d)
	e.data, e.used = d, time.Now()
	s.trim()
	gone := e.cancel
	s.mu.Unlock()
	if gone {
		os.RemoveAll(s.path(e.ID))
		return
	}
	if !s.keepFiles {
		for i := range e.Files {
			os.Remove(s.path(e.ID, fmt.Sprintf("%d.pcap", i)))
		}
		s.mu.Lock()
		e.Original = false
		s.mu.Unlock()
	}
	s.save(e)
	log.Printf("%s: %s packets, %s paths in %.1f s", e.Name, engine.Count(d.Meta.Packets), engine.Count(len(d.Access)), time.Since(start).Seconds())
	debug.FreeOSMemory()
}

func notes(d *engine.Dataset) (n []string) {
	m := &d.Meta
	if m.Truncated {
		n = append(n, "The file ends inside a packet, which happens when it is copied while tcpdump is still writing. Everything before that is counted.")
	}
	if m.Damaged != "" {
		n = append(n, "Part of the capture could not be read: "+m.Damaged+".")
	}
	if m.CutPkts*5 > m.Packets {
		n = append(n, "Packets were stored without their end (a small -s in tcpdump). Addresses, ports and sizes are right, but some names and services may be missing.")
	}
	if m.Folded {
		n = append(n, "There were too many addresses to keep apart, so the later ones are counted by network.")
	}
	if m.ConnsCut {
		n = append(n, "The list of single connections is not complete. Totals are.")
	}
	return
}

type saved struct {
	Version int
	Data    *engine.Dataset
}

func (s *Store) store(e *entry, d *engine.Dataset) error {
	tmp := s.path(e.ID, resultFile+".tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	z, _ := gzip.NewWriterLevel(f, gzip.BestSpeed)
	err = gob.NewEncoder(z).Encode(saved{resultVersion, d})
	if e := z.Close(); err == nil {
		err = e
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, s.path(e.ID, resultFile))
}

// trim drops the analyses that were not used for the longest time.
func (s *Store) trim() {
	var in []*entry
	for _, e := range s.list {
		if e.data != nil {
			in = append(in, e)
		}
	}
	sort.Slice(in, func(i, j int) bool { return in[i].used.After(in[j].used) })
	for i := loadedMax; i < len(in); i++ {
		in[i].data, in[i].set = nil, nil
	}
}

// Load returns the analysis of a capture with the user's names on it.
func (s *Store) Load(id string) (*query.Set, Info, error) {
	s.mu.Lock()
	e := s.list[id]
	if e == nil {
		s.mu.Unlock()
		return nil, Info{}, ErrNotFound
	}
	if e.State != Ready {
		in := e.Info
		s.mu.Unlock()
		if in.State == Failed {
			return nil, in, errors.New(in.Error)
		}
		return nil, in, errors.New("the analysis is still running")
	}
	d, names, in := e.data, s.names, e.Info
	e.used = time.Now()
	if e.set != nil && e.set.Names == names {
		set := e.set
		s.mu.Unlock()
		return set, in, nil
	}
	s.mu.Unlock()
	if d == nil {
		e.loadMu.Lock()
		defer e.loadMu.Unlock()
		s.mu.Lock()
		d = e.data
		s.mu.Unlock()
		if d == nil {
			f, err := os.Open(s.path(id, resultFile))
			if err != nil {
				return nil, in, err
			}
			defer f.Close()
			z, err := gzip.NewReader(f)
			if err != nil {
				return nil, in, err
			}
			var x saved
			if err := gob.NewDecoder(z).Decode(&x); err != nil {
				return nil, in, fmt.Errorf("the stored analysis cannot be read: %w", err)
			}
			d = x.Data
			s.mu.Lock()
			e.data = d
			s.trim()
			s.mu.Unlock()
		}
	}
	set := query.NewSet(d, names)
	s.mu.Lock()
	if e.data == d {
		e.set = set
	}
	s.mu.Unlock()
	return set, in, nil
}

// OpenFile opens an original file of a capture.
func (s *Store) OpenFile(id string, i int) (io.ReadCloser, error) {
	return os.Open(s.path(id, fmt.Sprintf("%d.pcap", i)))
}

// Names returns the user's names as text.
func (s *Store) Names() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.namesText
}

// SetNames checks and stores the user's names.
func (s *Store) SetNames(text string) error {
	n, err := query.ParseNames(text)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(s.dir, "names.txt"), []byte(text), 0o600); err != nil {
		return err
	}
	s.mu.Lock()
	s.names, s.namesText = n, text
	s.mu.Unlock()
	return nil
}
