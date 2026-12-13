package guard

import (
	"hash/fnv"
	"math/bits"
	"regexp"
	"strings"
	"unicode"
)

var slots = regexp.MustCompile(`\b[0-9]+\b|[a-fA-F0-9]{16,}`)

func SimHash(s string) uint64 {
	normalized := strings.ToLower(slots.ReplaceAllString(s, "#"))
	words := []string{}
	latin, cjk := []rune{}, []rune{}
	flushLatin := func() {
		if len(latin) > 0 {
			words = append(words, string(latin))
			latin = nil
		}
	}
	flushCJK := func() {
		if len(cjk) == 1 {
			words = append(words, string(cjk))
		}
		for _, n := range []int{2, 3} {
			for i := 0; i+n <= len(cjk); i++ {
				words = append(words, string(cjk[i:i+n]))
			}
		}
		cjk = nil
	}
	for _, ch := range normalized {
		if unicode.In(ch, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul) {
			flushLatin()
			cjk = append(cjk, ch)
		} else {
			flushCJK()
			if unicode.IsLetter(ch) || unicode.IsDigit(ch) || ch == '#' || ch == '_' {
				latin = append(latin, ch)
			} else {
				flushLatin()
			}
		}
	}
	flushLatin()
	flushCJK()
	var sums [64]int
	for _, word := range words {
		h := fnv.New64a()
		_, _ = h.Write([]byte(word))
		v := h.Sum64()
		// Avalanche the FNV bits before voting: short UTF-8 n-grams share long
		// prefixes and otherwise over-weight correlated low bits.
		v ^= v >> 33
		v *= 0xff51afd7ed558ccd
		v ^= v >> 33
		v *= 0xc4ceb9fe1a85ec53
		v ^= v >> 33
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
