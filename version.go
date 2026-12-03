package license

import (
	"strconv"
	"strings"
)

// version is a parsed X.Y.Z.
type version [3]uint64

// parseVersion parses "X.Y.Z" with an optional leading "v". Anything else
// (prerelease, build metadata, dev builds) is rejected.
func parseVersion(s string) (version, bool) {
	s = strings.TrimPrefix(s, "v")
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return version{}, false
	}
	var v version
	for i, p := range parts {
		if p == "" {
			return version{}, false
		}
		for _, r := range p {
			if r < '0' || r > '9' {
				return version{}, false
			}
		}
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return version{}, false
		}
		v[i] = n
	}
	return v, true
}

func (v version) String() string {
	return strconv.FormatUint(v[0], 10) + "." + strconv.FormatUint(v[1], 10) + "." + strconv.FormatUint(v[2], 10)
}

// greater reports whether v > o, numerically.
func (v version) greater(o version) bool {
	for i := range v {
		if v[i] != o[i] {
			return v[i] > o[i]
		}
	}
	return false
}
