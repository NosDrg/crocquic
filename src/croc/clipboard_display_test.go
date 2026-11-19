package croc

import "testing"

func TestClipboardRequiresLocalUnixDisplay(t *testing.T) {
	for _, tc := range []struct{ display, want string }{
		{":0", "unix/:0"}, {":1.0", "unix/:1.0"}, {"unix:0", "unix/:0"}, {"unix/:12.3", "unix/:12.3"},
		{"localhost:10.0", ""}, {"192.0.2.1:0", ""}, {"example.org:0", ""}, {"tcp/localhost:0", ""},
		{"", ""}, {":", ""}, {":0.bad", ""}, {":0.0.0", ""},
	} {
		got, ok := localClipboardDisplay(tc.display)
		if got != tc.want || ok != (tc.want != "") {
			t.Fatalf("display %q became %q, %v", tc.display, got, ok)
		}
	}
}
