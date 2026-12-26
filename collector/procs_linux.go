package main

import (
	"bytes"
	"os"
	"strconv"
	"time"
)

func listProcesses(known map[int]*process, now time.Time) ([]process, error) {
	d, err := os.Open("/proc")
	if err != nil {
		return nil, err
	}
	names, err := d.Readdirnames(-1)
	d.Close()
	if err != nil {
		return nil, err
	}
	var out []process
	for _, n := range names {
		pid, err := strconv.Atoi(n)
		if err != nil {
			continue
		}
		// Only new ones are read closely, and only while they are new enough to still be changing their name.
		if p := known[pid]; p != nil && now.Sub(p.Seen) > 2*time.Second && now.Sub(p.Seen)%time.Second > lookEvery {
			out = append(out, *p)
			continue
		}
		b, err := os.ReadFile("/proc/" + n + "/stat")
		if err != nil {
			continue
		}
		// pid (name) state ppid ... starttime is the 22nd field. A name can hold spaces and brackets.
		a, z := bytes.IndexByte(b, '('), bytes.LastIndexByte(b, ')')
		if a < 0 || z < a {
			continue
		}
		f := bytes.Fields(b[z+1:])
		if len(f) < 20 {
			continue
		}
		ppid, _ := strconv.Atoi(string(f[1]))
		birth, _ := strconv.ParseInt(string(f[19]), 10, 64)
		out = append(out, process{PID: pid, PPID: ppid, Name: string(b[a+1 : z]), birth: birth})
	}
	return out, nil
}
