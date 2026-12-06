package slalib

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/subiz/acclient/v2"
	apb "github.com/subiz/header/account"
)

// AddBusinessTime adds working seconds to start (Unix ms) using the account's
// timezone and business hours, as half-open local-day intervals. Overlapping
// shifts are merged, holidays skipped, and timezone offsets/IANA zones
// supported. An account without business hours is always open.
func AddBusinessTime(start, seconds int64, acc *apb.Account) (int64, error) {
	if seconds <= 0 {
		return 0, nil
	}
	if seconds > 10*366*86400 {
		return 0, fmt.Errorf("SLA duration exceeds ten years")
	}
	return walkSLABusinessTime(start, seconds*1000, acc)
}

// NextBusinessTime returns the first instant (Unix ms) inside a shift at or
// after now.
func NextBusinessTime(now int64, acc *apb.Account) (int64, error) {
	return walkSLABusinessTime(now, 0, acc)
}

func walkSLABusinessTime(start, remaining int64, acc *apb.Account) (int64, error) {
	tz := acc.GetTimezone()
	var loc *time.Location
	var err error
	if tz == "" {
		tz = "UTC"
	}
	if len(tz) == 6 && (tz[0] == '+' || tz[0] == '-') && tz[3] == ':' {
		h, e := strconv.Atoi(tz[1:3])
		if e != nil {
			return 0, e
		}
		m, e := strconv.Atoi(tz[4:])
		if e != nil {
			return 0, e
		}
		if h > 23 || m > 59 {
			return 0, fmt.Errorf("invalid timezone %s", tz)
		}
		offset := (h*60 + m) * 60
		if tz[0] == '-' {
			offset = -offset
		}
		loc = time.FixedZone(tz, offset)
	} else {
		loc, err = time.LoadLocation(tz)
		if err != nil {
			return 0, err
		}
	}
	bh := acc.GetBusinessHours()
	if len(bh.GetWorkingDays()) == 0 && len(bh.GetHolidays()) == 0 {
		return start + remaining, nil
	}
	cursor := time.UnixMilli(start).In(loc)
	parse := func(s string) (int, error) {
		p := strings.Split(s, ":")
		if len(p) != 2 {
			return 0, fmt.Errorf("invalid business hour %q", s)
		}
		h, e := strconv.Atoi(p[0])
		if e != nil {
			return 0, e
		}
		m, e := strconv.Atoi(p[1])
		if e != nil || h < 0 || h > 24 || m < 0 || m > 59 || h == 24 && m != 0 {
			return 0, fmt.Errorf("invalid business hour %q", s)
		}
		return h*60 + m, nil
	}
	for dayCount := 0; dayCount < 366*30; dayCount++ {
		day := time.Date(cursor.Year(), cursor.Month(), cursor.Day(), 0, 0, 0, 0, loc)
		holiday := false
		for _, h := range bh.GetHolidays() {
			if int(h.GetYear()) == day.Year() && int(h.GetMonth()) == int(day.Month()) && int(h.GetDay()) == day.Day() {
				holiday = true
				break
			}
		}
		intervals := [][2]int{}
		if !holiday {
			if len(bh.GetWorkingDays()) == 0 {
				intervals = append(intervals, [2]int{0, 1440})
			}
			for _, w := range bh.GetWorkingDays() {
				if w.GetWeekday() != "Everyday" && w.GetWeekday() != day.Weekday().String() {
					continue
				}
				a, e := parse(w.GetStartTime())
				if e != nil {
					return 0, e
				}
				b, e := parse(w.GetEndTime())
				if e != nil {
					return 0, e
				}
				if b <= a {
					return 0, fmt.Errorf("business shift must end after start")
				}
				intervals = append(intervals, [2]int{a, b})
			}
		}
		sort.Slice(intervals, func(i, j int) bool { return intervals[i][0] < intervals[j][0] })
		for _, v := range intervals {
			a := time.Date(day.Year(), day.Month(), day.Day(), v[0]/60, v[0]%60, 0, 0, loc)
			b := time.Date(day.Year(), day.Month(), day.Day(), v[1]/60, v[1]%60, 0, 0, loc)
			if cursor.After(a) {
				a = cursor
			}
			if !b.After(a) {
				continue
			}
			available := b.UnixMilli() - a.UnixMilli()
			if remaining < available {
				return a.UnixMilli() + remaining, nil
			}
			remaining -= available
			cursor = b
		}
		cursor = day.AddDate(0, 0, 1)
	}
	return 0, fmt.Errorf("SLA calendar has insufficient working time")
}

func acclientAccountForSLA(account string, needed bool) (*apb.Account, error) {
	if !needed {
		return nil, nil
	}
	return acclient.GetAccount(account)
}
