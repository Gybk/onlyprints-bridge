package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// BucketCount is the bucket resolution: weights are expressed in 1/10000 (0.01%).
const BucketCount = 10000

// Control is the implicit variant for the unassigned remainder and every fallback.
const Control = "control"

// VariantWeight assigns Weight buckets (out of BucketCount) to a named variant.
type VariantWeight struct {
	Name   string
	Weight uint16
}

// ExperimentDef describes an experiment; weights must sum to at most BucketCount.
type ExperimentDef struct {
	Key      string
	Enabled  bool
	Variants []VariantWeight
}

// Validate reports whether the definition is well formed (Enabled is not checked).
func (e ExperimentDef) Validate() error {
	if e.Key == "" {
		return errors.New("crypto: experiment key is empty")
	}
	if strings.IndexByte(e.Key, 0x00) >= 0 {
		return errors.New("crypto: experiment key contains NUL")
	}
	if len(e.Variants) == 0 {
		return errors.New("crypto: experiment has no variants")
	}
	seen := make(map[string]struct{}, len(e.Variants))
	var total uint64
	for _, v := range e.Variants {
		switch {
		case v.Name == "":
			return errors.New("crypto: variant name is empty")
		case v.Name == Control:
			return errors.New("crypto: variant name control is reserved")
		}
		if _, dup := seen[v.Name]; dup {
			return fmt.Errorf("crypto: duplicate variant %q", v.Name)
		}
		seen[v.Name] = struct{}{}
		total += uint64(v.Weight)
		if total > BucketCount {
			return fmt.Errorf("crypto: variant weights exceed %d", BucketCount)
		}
	}
	return nil
}

// AssignBucket maps a subject to a bucket in [0, BucketCount) using
// HMAC-SHA256(expKey, experimentKey || 0x00 || subjectID). The first 8 bytes of
// the MAC are reduced mod BucketCount; a 16-bit reduction would favour buckets
// below 5536 by ~17%. experimentKey must not contain NUL (ExperimentDef.Validate enforces this).
func AssignBucket(expKey [32]byte, experimentKey, subjectID string) uint16 {
	mac := hmac.New(sha256.New, expKey[:])
	mac.Write([]byte(experimentKey))
	mac.Write([]byte{0x00})
	mac.Write([]byte(subjectID))
	sum := mac.Sum(nil)
	return uint16(binary.BigEndian.Uint64(sum[:8]) % BucketCount)
}

// EvaluateVariant returns the subject's variant. Malformed or disabled
// experiments always yield Control (a kill switch beats overrides); otherwise a
// non-empty override naming a declared variant or Control wins; an empty
// subject yields Control; everything else is bucketed by cumulative weight.
func EvaluateVariant(expKey [32]byte, exp ExperimentDef, subjectID string, override *string) string {
	if !exp.Enabled || exp.Validate() != nil {
		return Control
	}
	if override != nil && *override != "" {
		if *override == Control {
			return Control
		}
		for _, v := range exp.Variants {
			if v.Name == *override {
				return v.Name
			}
		}
	}
	if subjectID == "" {
		return Control
	}
	bucket := uint64(AssignBucket(expKey, exp.Key, subjectID))
	var upper uint64
	for _, v := range exp.Variants {
		upper += uint64(v.Weight)
		if bucket < upper {
			return v.Name
		}
	}
	return Control
}
