// Copyright 2026 Chris Molozian, and Provet Authors.
// SPDX-License-Identifier: Apache-2.0

package provet

import (
	"math"
	"strconv"
	"time"

	"google.golang.org/protobuf/reflect/protoreflect"
)

// Timestamps and Durations are read as Protovalidate reads them through
// CEL: Timestamps are normalized, carrying nanos over into seconds, and
// Durations become a time.Duration, the sum of seconds and nanos clamped to
// its range. Values that are out of range or not normalized are only
// rejected with WithStrictTime.

// The range of valid Timestamps and Durations, from timestamp.proto and
// duration.proto.
const (
	minTimestampSeconds = -62135596800 // 0001-01-01T00:00:00Z
	maxTimestampSeconds = 253402300799 // 9999-12-31T23:59:59Z
	maxDurationSeconds  = 315576000000 // 10,000 years
)

// timeFields reads the seconds and nanos of the Timestamp or Duration
// messages of one descriptor.
type timeFields struct {
	secs, nanos protoreflect.FieldDescriptor
}

func timeFieldsOf(md protoreflect.MessageDescriptor) timeFields {
	fields := md.Fields()
	return timeFields{secs: fields.ByNumber(1), nanos: fields.ByNumber(2)}
}

func (t timeFields) read(v protoreflect.Value) (secs, nanos int64) {
	m := v.Message()
	return m.Get(t.secs).Int(), m.Get(t.nanos).Int()
}

func (t timeFields) timestamp(v protoreflect.Value) instant {
	return newInstant(t.read(v))
}

func (t timeFields) duration(v protoreflect.Value) time.Duration {
	return clampDuration(t.read(v))
}

// timestampOf reads a Timestamp of any descriptor, such as a rule value.
func timestampOf(v protoreflect.Value) instant {
	return timeFieldsOf(v.Message().Descriptor()).timestamp(v)
}

// durationOf reads a Duration of any descriptor, such as a rule value.
func durationOf(v protoreflect.Value) time.Duration {
	return timeFieldsOf(v.Message().Descriptor()).duration(v)
}

// instant is a normalized Timestamp: 0 <= nanos < 1e9. Its range exceeds
// time.Time's Unix conversions, so it is compared field by field.
type instant struct {
	secs  int64
	nanos int32
}

// newInstant normalizes secs and nanos, saturating seconds at the int64
// range.
func newInstant(secs, nanos int64) instant {
	carry := nanos / 1e9
	nanos %= 1e9
	if nanos < 0 {
		carry--
		nanos += 1e9
	}
	switch {
	case carry > 0 && secs > math.MaxInt64-carry:
		secs = math.MaxInt64
	case carry < 0 && secs < math.MinInt64-carry:
		secs = math.MinInt64
	default:
		secs += carry
	}
	return instant{secs: secs, nanos: int32(nanos)}
}

func instantOfTime(t time.Time) instant {
	return instant{secs: t.Unix(), nanos: int32(t.Nanosecond())}
}

func compareInstants(a, b instant) (int, bool) {
	switch {
	case a.secs < b.secs:
		return -1, true
	case a.secs > b.secs:
		return 1, true
	case a.nanos < b.nanos:
		return -1, true
	case a.nanos > b.nanos:
		return 1, true
	}
	return 0, true
}

// add returns a + d.
func (a instant) add(d time.Duration) instant {
	return newInstant(a.secs+int64(d/time.Second), int64(a.nanos)+int64(d%time.Second))
}

func (a instant) time() time.Time {
	return time.Unix(a.secs, int64(a.nanos)).UTC()
}

// clampDuration returns secs + nanos as a time.Duration, clamped to its
// range, as durationpb's AsDuration does.
func clampDuration(secs, nanos int64) time.Duration {
	d := time.Duration(secs) * time.Second
	overflow := d/time.Second != time.Duration(secs)
	d += time.Duration(nanos)
	overflow = overflow || secs < 0 && nanos < 0 && d > 0 || secs > 0 && nanos > 0 && d < 0
	switch {
	case !overflow:
		return d
	case secs < 0:
		return math.MinInt64
	default:
		return math.MaxInt64
	}
}

func compareDurations(a, b time.Duration) (int, bool) {
	return compareNumbers(int64(a), int64(b))
}

func formatDuration(d time.Duration) string {
	return strconv.FormatFloat(d.Seconds(), 'f', -1, 64) + "s"
}

func formatTimestamp(t instant) string {
	return t.time().Format(time.RFC3339Nano)
}

// validTimestamp and validDuration report whether a Timestamp or Duration
// is in range and normalized.
func validTimestamp(secs, nanos int64) bool {
	return minTimestampSeconds <= secs && secs <= maxTimestampSeconds && 0 <= nanos && nanos < 1e9
}

func validDuration(secs, nanos int64) bool {
	return -maxDurationSeconds <= secs && secs <= maxDurationSeconds && -1e9 < nanos && nanos < 1e9 &&
		(secs <= 0 && nanos <= 0 || secs >= 0 && nanos >= 0)
}

// wellFormedTime rejects Timestamps or Durations that are out of range or
// not normalized; see WithStrictTime. Only values it accepts are checked
// against rules, the other rules of the value.
type wellFormedTime struct {
	fields timeFields
	valid  func(secs, nanos int64) bool
	site   *site
	msg    string
	rules  []valueRule
}

func newWellFormedTime(fd protoreflect.FieldDescriptor, duration bool) *wellFormedTime {
	w := &wellFormedTime{fields: timeFieldsOf(fd.Message())}
	if duration {
		w.valid, w.msg, w.site = validDuration, "must be a valid duration", &site{id: "duration.valid", fd: fd}
	} else {
		w.valid, w.msg, w.site = validTimestamp, "must be a valid timestamp", &site{id: "timestamp.valid", fd: fd}
	}
	return w
}

func (w *wellFormedTime) check(st *state, val protoreflect.Value) {
	if !w.valid(w.fields.read(val)) {
		st.add(w.site, w.msg, val, protoreflect.Value{})
		return
	}
	for _, r := range w.rules {
		if r.check(st, val); st.stop() {
			return
		}
	}
}
