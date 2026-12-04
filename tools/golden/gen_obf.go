// Deterministic AmneziaWG obfuscation-chain golden vectors.
//
// The obf chain lives behind unexported symbols (`newObfChain`,
// `newBytesObf`, ...) in the reference package. This file reaches them with
// `//go:linkname` and returns each `obf` as `any`, then type-asserts to a
// locally declared interface with the identical method set (Go interfaces are
// structural), so the reference implementation runs unmodified.
//
// `gen.go`'s use of the `device` package (via `IpcSet`) keeps the `obf*`
// functions reachable, so the linker emits the symbols. Build with
// `-ldflags=-checklinkname=0` (see README).
//
// `t` snapshots the reference `time.Now()` output; `r`/`rc`/`rd` are random,
// so only their lengths and post-processing are recorded.

package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
	_ "unsafe"
)

// obfLike mirrors the unexported `device.obf` interface.
type obfLike interface {
	Obfuscate(dst, src []byte)
	Deobfuscate(dst, src []byte) bool
	ObfuscatedLen(srcLen int) int
	DeobfuscatedLen(srcLen int) int
}

//go:linkname newBytesObf github.com/amnezia-vpn/amneziawg-go/v3/device.newBytesObf
func newBytesObf(string) (obfLike, error)

//go:linkname newTimestampObf github.com/amnezia-vpn/amneziawg-go/v3/device.newTimestampObf
func newTimestampObf(string) (obfLike, error)

//go:linkname newRandObf github.com/amnezia-vpn/amneziawg-go/v3/device.newRandObf
func newRandObf(string) (obfLike, error)

//go:linkname newRandCharObf github.com/amnezia-vpn/amneziawg-go/v3/device.newRandCharObf
func newRandCharObf(string) (obfLike, error)

//go:linkname newRandDigitsObf github.com/amnezia-vpn/amneziawg-go/v3/device.newRandDigitsObf
func newRandDigitsObf(string) (obfLike, error)

//go:linkname newDataObf github.com/amnezia-vpn/amneziawg-go/v3/device.newDataObf
func newDataObf(string) (obfLike, error)

//go:linkname newDataStringObf github.com/amnezia-vpn/amneziawg-go/v3/device.newDataStringObf
func newDataStringObf(string) (obfLike, error)

//go:linkname newDataSizeObf github.com/amnezia-vpn/amneziawg-go/v3/device.newDataSizeObf
func newDataSizeObf(string) (obfLike, error)

func buildTag(tag, arg string) (obfLike, error) {
	var (
		value obfLike
		err   error
	)
	switch tag {
	case "b":
		value, err = newBytesObf(arg)
	case "t":
		value, err = newTimestampObf(arg)
	case "r":
		value, err = newRandObf(arg)
	case "rc":
		value, err = newRandCharObf(arg)
	case "rd":
		value, err = newRandDigitsObf(arg)
	case "d":
		value, err = newDataObf(arg)
	case "ds":
		value, err = newDataStringObf(arg)
	case "dz":
		value, err = newDataSizeObf(arg)
	default:
		return nil, fmt.Errorf("unknown tag %q", tag)
	}
	if err != nil {
		return nil, err
	}
	return value, nil
}

type obfVectorEntry struct {
	Tag      string  `json:"tag"`
	Arg      string  `json:"arg"`
	Src      string  `json:"src"`
	SrcLen   int     `json:"src_len"`
	ObfLen   int     `json:"obf_len"`
	DeobfLen int     `json:"deobf_len"`
	Out      string  `json:"out,omitempty"`
	Now      *uint32 `json:"now,omitempty"`
	Random   bool    `json:"random"`
}

type obfVectors struct {
	Note    string           `json:"note"`
	Entries []obfVectorEntry `json:"entries"`
}

func writeObfVectors(outDir string) error {
	var entries []obfVectorEntry

	add := func(tag, arg string, src []byte, random bool) error {
		o, err := buildTag(tag, arg)
		if err != nil {
			return fmt.Errorf("%s %q: %w", tag, arg, err)
		}
		src = append([]byte(nil), src...)
		obfLen := o.ObfuscatedLen(len(src))
		dst := make([]byte, obfLen)
		o.Obfuscate(dst, src)
		entry := obfVectorEntry{
			Tag:      tag,
			Arg:      arg,
			Src:      hex.EncodeToString(src),
			SrcLen:   len(src),
			ObfLen:   obfLen,
			DeobfLen: o.DeobfuscatedLen(obfLen),
			Random:   random,
		}
		if !random {
			entry.Out = hex.EncodeToString(dst)
		}
		entries = append(entries, entry)
		return nil
	}

	// Deterministic tags: exact bytes.
	for _, arg := range []string{"0x0102", "aabbcc", "00", "deadBEEF"} {
		if err := add("b", arg, []byte("hello"), false); err != nil {
			return err
		}
	}

	sources := [][]byte{
		{},
		{0x61},
		[]byte("hello world"),
		func() []byte {
			b := make([]byte, 16)
			for i := range b {
				b[i] = byte(i)
			}
			return b
		}(),
	}
	for _, src := range sources {
		if err := add("d", "", src, false); err != nil {
			return err
		}
		if err := add("ds", "", src, false); err != nil {
			return err
		}
	}

	for _, arg := range []string{"1", "2", "4"} {
		for _, n := range []int{0, 1, 255, 256, 4096} {
			if err := add("dz", arg, make([]byte, n), false); err != nil {
				return err
			}
		}
	}

	ts, err := timestampEntry()
	if err != nil {
		return err
	}
	entries = append(entries, ts)

	// Random tags: lengths + charset/digit post-processing only.
	for _, tag := range []string{"r", "rc", "rd"} {
		for _, arg := range []string{"0", "8", "32"} {
			if err := add(tag, arg, []byte("hello"), true); err != nil {
				return err
			}
		}
	}

	vectors := obfVectors{
		Note: "Go-reference AWG obf vectors. Deterministic entries (b/d/ds/dz/t) " +
			"must match byte-for-byte; random entries (r/rc/rd) only length + charset. " +
			"Generated by tools/golden (see README).",
		Entries: entries,
	}
	data, err := json.MarshalIndent(vectors, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	path := filepath.Join(outDir, "obf.json")
	return os.WriteFile(path, data, 0o644)
}

// timestampEntry runs the reference `timestampObf` until its 4-byte output
// matches a freshly sampled `time.Now().Unix()`, so the recorded `now` and
// bytes are consistent without decoding the output.
func timestampEntry() (obfVectorEntry, error) {
	for attempt := 0; attempt < 200; attempt++ {
		want := uint32(time.Now().Unix())
		o, err := buildTag("t", "")
		if err != nil {
			return obfVectorEntry{}, err
		}
		dst := make([]byte, o.ObfuscatedLen(0))
		o.Obfuscate(dst, nil)
		if binary.BigEndian.Uint32(dst) == want {
			return obfVectorEntry{
				Tag:      "t",
				Arg:      "",
				Src:      "",
				SrcLen:   0,
				ObfLen:   o.ObfuscatedLen(0),
				DeobfLen: o.DeobfuscatedLen(0),
				Out:      hex.EncodeToString(dst),
				Now:      &want,
			}, nil
		}
	}
	return obfVectorEntry{}, errors.New("could not capture a stable timestamp")
}
