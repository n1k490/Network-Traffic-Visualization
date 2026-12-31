package store

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nakadi/internal/testcap"
)

func small() []byte {
	c := testcap.New()
	c.Talk("192.168.0.2", 50000, "10.20.30.40", 443, []byte("a"), []byte("b"))
	return c.Bytes()
}

func put(t *testing.T, s *Store, files ...[]byte) Info {
	t.Helper()
	u, err := s.NewUpload(0)
	if err != nil {
		t.Fatal(err)
	}
	for i, b := range files {
		if err := u.Add(`C:\caps\part`+string(rune('0'+i))+".pcap", bytes.NewReader(b)); err != nil {
			t.Fatal(err)
		}
	}
	in, err := u.Done("")
	if err != nil {
		t.Fatal(err)
	}
	return in
}

func wait(t *testing.T, s *Store, id string) Info {
	t.Helper()
	for i := 0; i < 200; i++ {
		in, err := s.Get(id)
		if err != nil {
			t.Fatal(err)
		}
		if in.State == Ready || in.State == Failed {
			return in
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the analysis does not end")
	return Info{}
}

func TestLifeOfACapture(t *testing.T) {
	dir := t.TempDir()
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	s, err := Open(ctx, dir, time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	in := wait(t, s, put(t, s, small()).ID)
	if in.State != Ready || in.Packets != 7 || in.Name != "part0.pcap" || in.Expires.IsZero() {
		t.Fatalf("%+v", in)
	}
	if err := s.SetNames("10.20.30.40 web"); err != nil {
		t.Fatal(err)
	}
	set, _, err := s.Load(in.ID)
	if err != nil || len(set.Access) != 1 || set.Label(set.Access[0].Dst) != "web" {
		t.Fatal(err)
	}

	// a restart finds everything again
	s2, err := Open(ctx, dir, time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	set, again, err := s2.Load(in.ID)
	if err != nil || again.Packets != 7 || set.Label(set.Access[0].Dst) != "web" {
		t.Fatal(err)
	}
	keep := true
	if x, err := s2.Change(in.ID, nil, &keep); err != nil || !x.Keep || !x.Expires.IsZero() {
		t.Fatal(x, err)
	}
	if err := s2.Delete(in.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "captures", in.ID)); !os.IsNotExist(err) {
		t.Error("files are left behind")
	}
	if _, _, err := s2.Load(in.ID); err != ErrNotFound {
		t.Error(err)
	}
}

func TestPiecesAreReadInOrderOfTime(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	s, _ := Open(ctx, t.TempDir(), 0, true)
	c := testcap.New()
	c.Talk("192.168.0.2", 50000, "10.20.30.40", 443, []byte("a"), []byte("b"))
	a, b := testcap.New(), testcap.New()
	a.Packets, b.Packets = c.Packets[:3], c.Packets[3:]
	in := wait(t, s, put(t, s, b.Bytes(), a.Bytes()).ID) // the later piece first
	set, _, err := s.Load(in.ID)
	if err != nil {
		t.Fatal(err)
	}
	if in.Packets != 7 || len(set.Access) != 1 || set.Access[0].Conns != 1 || set.Access[0].Flags != 0 || in.Files[0].Name != "part1.pcap" || !in.Expires.IsZero() {
		t.Errorf("%+v %+v", in, set.Access)
	}
}

func TestBadUploads(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	dir := t.TempDir()
	s, _ := Open(ctx, dir, 0, false)
	u, _ := s.NewUpload(100)
	if err := u.Add("a.pcap", bytes.NewReader(make([]byte, 101))); err != ErrTooBig {
		t.Error(err)
	}
	u.Abort()
	u, _ = s.NewUpload(0)
	u.Add("notes.txt", strings.NewReader("only text, sorry"))
	if _, err := u.Done(""); err == nil {
		t.Error("text was accepted")
	}
	u.Abort()
	arp := testcap.New()
	arp.Frame(1, append(make([]byte, 12), 8, 6, 0, 1))
	if in := wait(t, s, put(t, s, arp.Bytes()).ID); in.State != Failed || in.Error == "" {
		t.Errorf("%+v", in)
	}
	in := wait(t, s, put(t, s, small()).ID)
	time.Sleep(50 * time.Millisecond)
	if _, err := os.Stat(filepath.Join(dir, "captures", in.ID, "0.pcap")); !os.IsNotExist(err) {
		t.Error("the original file was kept although nobody wanted that")
	}
}

func TestOldCapturesGo(t *testing.T) {
	dir := t.TempDir()
	ctx, stop := context.WithCancel(context.Background())
	s, _ := Open(ctx, dir, time.Second, true)
	in := wait(t, s, put(t, s, small()).ID)
	time.Sleep(1100 * time.Millisecond)
	stop()
	ctx, stop = context.WithCancel(context.Background())
	defer stop()
	s, _ = Open(ctx, dir, time.Second, true)
	time.Sleep(300 * time.Millisecond)
	if _, err := s.Get(in.ID); err != ErrNotFound {
		t.Error("an old capture is still there")
	}
}
