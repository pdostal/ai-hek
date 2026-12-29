package workload

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const DefaultCgroupRoot = "/sys/fs/cgroup"

var validCgroupRel = regexp.MustCompile(`^[A-Za-z0-9_.@/-]+$`)

// Resolver locates the anchored slice cgroup and checks that the unit is in it.
type Resolver struct {
	Root      string // defaults to /sys/fs/cgroup
	Scope     string // user or system
	User      string
	Slice     string
	Unit      string
	LookupUID func(string) (uint32, error)
}

// Info describes the resolved cgroup layout.
type Info struct {
	AnchorPath   string // relative to /sys/fs/cgroup
	UnitPath     string // relative to /sys/fs/cgroup
	Level        int    // nftables socket cgroupv2 level for AnchorPath
	AnchorExists bool
	UnitExists   bool
}

// Resolve computes the anchor path. A missing anchor is an error; a missing
// unit cgroup is reported with UnitExists=false so the baseline can still be
// installed before a workload is moved into the slice.
func (r Resolver) Resolve() (Info, error) {
	root := r.Root
	if root == "" {
		root = DefaultCgroupRoot
	}
	if !validCgroupRel.MatchString(r.Slice) || strings.Contains(r.Slice, "..") || !strings.HasSuffix(r.Slice, ".slice") {
		return Info{}, fmt.Errorf("invalid slice name %q", r.Slice)
	}
	var anchor string
	switch r.Scope {
	case "user":
		if r.User == "" {
			return Info{}, fmt.Errorf("user scope requires a user name")
		}
		lookup := r.LookupUID
		if lookup == nil {
			lookup = lookupUID
		}
		uid, err := lookup(r.User)
		if err != nil {
			return Info{}, fmt.Errorf("resolve user %q: %w", r.User, err)
		}
		base := fmt.Sprintf("user.slice/user-%d.slice/user@%d.service", uid, uid)
		found, err := findSliceDirs(filepath.Join(root, filepath.FromSlash(base)), r.Slice)
		if err != nil {
			return Info{}, err
		}
		if len(found) == 0 {
			return Info{AnchorPath: base + "/" + r.Slice}, fmt.Errorf("anchor cgroup %s does not exist under /sys/fs/cgroup (is the anchor unit running?)", base+"/"+r.Slice)
		}
		if len(found) > 1 {
			return Info{}, fmt.Errorf("ambiguous anchor slice %q: found %d cgroups", r.Slice, len(found))
		}
		anchor = base + "/" + found[0]
	case "system":
		found, err := findSliceDirs(root, r.Slice)
		if err != nil {
			return Info{}, err
		}
		var systemFound []string
		for _, f := range found {
			if strings.HasPrefix(f, "user.slice/") || strings.HasPrefix(f, "user-") {
				continue
			}
			systemFound = append(systemFound, f)
		}
		if len(systemFound) == 0 {
			return Info{}, fmt.Errorf("anchor cgroup %q does not exist under /sys/fs/cgroup (is the anchor unit running?)", r.Slice)
		}
		if len(systemFound) > 1 {
			return Info{}, fmt.Errorf("ambiguous anchor slice %q: found %d cgroups", r.Slice, len(systemFound))
		}
		anchor = systemFound[0]
	default:
		return Info{}, fmt.Errorf("unsupported workload scope %q", r.Scope)
	}
	if !validCgroupRel.MatchString(anchor) {
		return Info{}, fmt.Errorf("invalid anchor cgroup path %q", anchor)
	}
	info := Info{
		AnchorPath:   anchor,
		UnitPath:     anchor + "/" + r.Unit,
		Level:        strings.Count(anchor, "/") + 1,
		AnchorExists: true,
	}
	if !validCgroupRel.MatchString(info.UnitPath) {
		return Info{}, fmt.Errorf("invalid unit cgroup path %q", info.UnitPath)
	}
	if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(info.UnitPath))); err == nil {
		info.UnitExists = true
	} else if !os.IsNotExist(err) {
		return Info{}, fmt.Errorf("stat unit cgroup: %w", err)
	}
	return info, nil
}

// findSliceDirs returns slash-separated relative paths of cgroup directories
// named slice below base, up to a sane depth.
func findSliceDirs(base, slice string) ([]string, error) {
	base = filepath.Clean(base)
	var found []string
	err := filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(base, path)
		if rerr != nil {
			return nil
		}
		depth := 0
		if rel != "." {
			depth = strings.Count(filepath.ToSlash(rel), "/") + 1
		}
		if depth > 6 {
			return filepath.SkipDir
		}
		if depth > 0 && d.Name() == slice {
			found = append(found, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return found, nil
}

func lookupUID(name string) (uint32, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid uid for %q", name)
	}
	return uint32(n), nil
}

// AnchorProcs returns the process names found in the anchor cgroup subtree.
func AnchorProcs(root, anchorRel string) ([]string, error) {
	if root == "" {
		root = DefaultCgroupRoot
	}
	base := filepath.Join(root, filepath.FromSlash(anchorRel))
	var names []string
	err := filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || d.Name() != "cgroup.procs" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		for _, f := range strings.Fields(string(data)) {
			comm, err := os.ReadFile(filepath.Join("/proc", f, "comm"))
			if err == nil {
				names = append(names, strings.TrimSpace(string(comm)))
			}
		}
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return names, nil
}
