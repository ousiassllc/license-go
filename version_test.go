package license

import "testing"

func TestParseVersion(t *testing.T) {
	for in, want := range map[string]string{"1.2.3": "1.2.3", "v1.2.3": "1.2.3", "0.0.0": "0.0.0", "10.20.30": "10.20.30"} {
		v, ok := parseVersion(in)
		if !ok || v.String() != want {
			t.Errorf("parseVersion(%q) = %v, %v", in, v, ok)
		}
	}
	for _, in := range []string{"", "dev", "1.2", "1.2.3.4", "1.2.3-rc1", "1.2.3+build", "1.2.x", "1..3", "vv1.2.3", "-1.2.3", " 1.2.3", "1.2.99999999999999999999999"} {
		if _, ok := parseVersion(in); ok {
			t.Errorf("parseVersion(%q) accepted", in)
		}
	}
}

func TestVersionGreaterIsNumeric(t *testing.T) {
	v := func(s string) version { r, _ := parseVersion(s); return r }
	for _, tt := range []struct {
		a, b string
		want bool
	}{
		{"1.10.0", "1.9.0", true}, // a string comparison would say false
		{"1.9.0", "1.10.0", false},
		{"2.0.0", "1.99.99", true},
		{"1.2.3", "1.2.3", false},
		{"1.2.4", "1.2.3", true},
		{"1.2.3", "1.2.4", false},
	} {
		if got := v(tt.a).greater(v(tt.b)); got != tt.want {
			t.Errorf("%s > %s = %v, want %v", tt.a, tt.b, got, tt.want)
		}
	}
}
