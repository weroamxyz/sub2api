package roamguard

import (
	"hash/fnv"
	"math/bits"
	"regexp"
	"strings"
)

var slots = regexp.MustCompile(`\b[0-9]+\b|[a-fA-F0-9]{16,}`)

func SimHash(s string) uint64 {
	words := strings.Fields(strings.ToLower(slots.ReplaceAllString(s, "#")))
	var sums [64]int
	for _, word := range words {
		h := fnv.New64a()
		_, _ = h.Write([]byte(word))
		v := h.Sum64()
		for i := range sums {
			if v&(1<<i) != 0 {
				sums[i]++
			} else {
				sums[i]--
			}
		}
	}
	var v uint64
	for i, n := range sums {
		if n > 0 {
			v |= 1 << i
		}
	}
	return v
}
func Similar(a, b uint64) bool { return bits.OnesCount64(a^b) <= 3 }
