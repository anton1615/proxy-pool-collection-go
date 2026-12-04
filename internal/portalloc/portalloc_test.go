package portalloc

import "testing"

type fakeCounter struct {
	next  int
	calls int
}

func (f *fakeCounter) NextPort(key string, base int) (int, error) {
	f.calls++
	out := f.next
	f.next++
	return out, nil
}

func TestAllocateSkipsBusy(t *testing.T) {
	c := &fakeCounter{next: 20014}
	a := &Allocator{Counter: c, Free: func(p int) bool { return p != 20014 }}
	port, err := a.Allocate("public_port", 20000)
	if err != nil {
		t.Fatalf("allocate: %v", err)
	}
	if port != 20015 || c.calls != 2 {
		t.Fatalf("port=%d calls=%d", port, c.calls)
	}
}

// A band can open with the listeners a restart creates back to back; the
// default must walk past all of them.
func TestAllocateDefaultSkipsLongBusyRun(t *testing.T) {
	c := &fakeCounter{next: 30000}
	a := &Allocator{Counter: c, Free: func(p int) bool { return p >= 30025 }}
	port, err := a.Allocate("internal_port", 30000)
	if err != nil {
		t.Fatalf("allocate: %v", err)
	}
	if port != 30025 || c.calls != 26 {
		t.Fatalf("port=%d calls=%d", port, c.calls)
	}
}
