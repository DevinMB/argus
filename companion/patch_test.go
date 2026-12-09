package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSecurityPackagesAndSummaries(t *testing.T) {
	sim := `Inst libc6 [2.41-11] (2.41-12 Debian-Security:13/stable-security [amd64])
Inst curl [8.14.1-2] (8.14.1-3 Debian:13.2/stable [amd64])
Inst openssl [3.5.1-1] (3.5.4-1 Debian-Security:13/stable-security [amd64])`
	if got := securityPackages(sim); !reflect.DeepEqual(got, []string{"libc6", "openssl"}) {
		t.Fatalf("got %v", got)
	}
	n, z := 12, 1
	if s := summarize("security", &Updates{Pending: &n}, &Updates{Pending: &z}, ""); s != "security updates: 11 package(s) updated, 1 still pending" {
		t.Fatal(s)
	}
	if got := missing([]string{"web/healthy", "db/", "job/"}, []string{"web/starting", "db/"}); !reflect.DeepEqual(got, []string{"web", "job"}) {
		t.Fatalf("missing %v", got)
	}
	if localNow(time.Date(2027, 1, 17, 12, 0, 0, 0, time.UTC)).Weekday != 6 {
		t.Fatal("Sunday must be 6 (Monday 0)")
	}
}

func TestZfsRoot(t *testing.T) {
	p := filepath.Join(t.TempDir(), "mountinfo")
	_ = os.WriteFile(p, []byte("22 1 0:21 / / rw - zfs rpool/ROOT/pve-1 rw\n23 22 0:22 / /data rw - zfs rpool/data rw\n"), 0o644)
	if got := zfsRoot(p); got != "rpool/ROOT/pve-1" {
		t.Fatal(got)
	}
}

func newTestPatcher(t *testing.T, rebootNeeded bool) (*Patcher, *[]string, *int) {
	dir := t.TempDir()
	c := newCollector()
	c.DockerSocket = filepath.Join(dir, "no-docker")
	c.MountInfo = filepath.Join(dir, "mountinfo")
	c.RebootFile = filepath.Join(dir, "reboot-required")
	if rebootNeeded {
		_ = os.WriteFile(c.RebootFile, nil, 0o644)
	}
	c.run = func(string, ...string) (string, int, error) { return "", 0, nil }
	var ran []string
	reboots := 0
	p := newPatcher(dir, c)
	p.run = func(_ time.Duration, env []string, name string, args ...string) (string, error) {
		ran = append(ran, name+" "+strings.Join(args, " "))
		return "ok\n", nil
	}
	p.reboot = func() error { reboots++; return nil }
	return p, &ran, &reboots
}

func TestARunPatchesAndOnlyRebootsWhenAllowed(t *testing.T) {
	if !has("apt-get") && !has("dnf") && !has("apk") {
		t.Skip("no package manager on this machine")
	}
	p, ran, reboots := newTestPatcher(t, true)
	p.Start(&PatchGrant{Run: 7, Level: "full", Reboot: false})
	s := p.State()
	if s.State != "ok" || !strings.Contains(s.Summary, "needs a reboot") || *reboots != 0 {
		t.Fatalf("no reboot allowed: %+v, reboots %d", s, *reboots)
	}
	if len(*ran) == 0 {
		t.Fatal("nothing ran")
	}
	p2, _, reboots2 := newTestPatcher(t, true)
	p2.Start(&PatchGrant{Run: 8, Level: "full", Reboot: true})
	if p2.State().State != "rebooting" || *reboots2 != 1 || !p2.Busy() {
		t.Fatalf("want a reboot: %+v", p2.State())
	}
	p2.AfterBoot()
	if s := p2.State(); s.State != "ok" || !strings.Contains(s.Summary, "rebooted") {
		t.Fatalf("after boot: %+v", s)
	}
}

func TestAFailedStepFailsTheRun(t *testing.T) {
	if !has("apt-get") && !has("dnf") && !has("apk") {
		t.Skip("no package manager on this machine")
	}
	p, _, _ := newTestPatcher(t, false)
	p.run = func(time.Duration, []string, string, ...string) (string, error) {
		return "E: dpkg was interrupted", os.ErrPermission
	}
	p.Start(&PatchGrant{Run: 9, Level: "full"})
	if s := p.State(); s.State != "failed" || !strings.Contains(s.Log, "dpkg was interrupted") {
		t.Fatalf("got %+v", s)
	}
}

func TestARunInterruptedByARestartIsSettledFromWhatIsPending(t *testing.T) {
	if !has("apt-get") && !has("dnf") && !has("apk") {
		t.Skip("no package manager on this machine")
	}
	// argus (CT 100): the upgrade finished, the companion restarted mid-run, and
	// its record said "running" for good, holding every other host's turn.
	p, _, _ := newTestPatcher(t, false)
	busy := 2
	p.pkgBusy, p.pkgWait = func() bool { busy--; return busy > 0 }, time.Millisecond
	p.save(&PatchState{Run: 16, State: "running", At: 1})
	p.AfterBoot()
	if s := p.State(); s.State != "ok" || !strings.Contains(s.Summary, "restarted during the run") {
		t.Fatalf("got %+v", s)
	}
	if pkgBusyProc(t.TempDir()) {
		t.Fatal("an empty /proc has no package manager")
	}
}

func TestAnInterruptedRunThatAllowedARebootStillReboots(t *testing.T) {
	if !has("apt-get") && !has("dnf") && !has("apk") {
		t.Skip("no package manager on this machine")
	}
	// mars-b: Patch now installed everything, the companion restarted mid-run,
	// and the host kept saying "needs a reboot" however often it was patched.
	p, _, reboots := newTestPatcher(t, true)
	p.pkgBusy = func() bool { return false }
	p.save(&PatchState{Run: 12, State: "running", At: 1, Reboot: true})
	p.AfterBoot()
	if s := p.State(); s.State != "rebooting" || *reboots != 1 {
		t.Fatalf("got %+v after %d reboots", s, *reboots)
	}

	p, _, reboots = newTestPatcher(t, true)
	p.pkgBusy = func() bool { return false }
	p.save(&PatchState{Run: 13, State: "running", At: 1})
	p.AfterBoot()
	if s := p.State(); s.State != "ok" || *reboots != 0 || !strings.Contains(s.Summary, "left for its next window") {
		t.Fatalf("a run that did not allow a reboot rebooted: %+v", s)
	}
}

func TestUnattendedUpgradesWaitingForShutdownIsNotAPackageManagerAtWork(t *testing.T) {
	proc := t.TempDir()
	write := func(pid, comm, cmdline string) {
		_ = os.MkdirAll(filepath.Join(proc, pid), 0o755)
		_ = os.WriteFile(filepath.Join(proc, pid, "comm"), []byte(comm+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(proc, pid, "cmdline"), []byte(cmdline), 0o644)
	}
	write("812", "unattended-upgr", "/usr/bin/python3\x00/usr/share/unattended-upgrades/unattended-upgrade-shutdown\x00--wait-for-signal\x00")
	if pkgBusyProc(proc) {
		t.Fatal("Ubuntu's always-running shutdown helper counted as apt at work")
	}
	write("4100", "unattended-upgr", "/usr/bin/python3\x00/usr/bin/unattended-upgrade\x00")
	if !pkgBusyProc(proc) {
		t.Fatal("a real unattended-upgrade run was missed")
	}
}

func TestAStaleRunningRecordDoesNotMakeTheCompanionBusy(t *testing.T) {
	// A record left "running" by a restart blocked patching and self-updates for good.
	p, _, _ := newTestPatcher(t, false)
	p.save(&PatchState{Run: 16, State: "running", At: 1})
	if p.Busy() {
		t.Fatal("a stale record on disk made the companion busy")
	}
	p.active.Store(true)
	if !p.Busy() {
		t.Fatal("a run in this process is busy")
	}
}

// Design decision 22: an urgent run installs only the packages Argus named,
// and of those only what this host itself reports as pending security updates.
func TestAnUrgentRunInstallsOnlyItsOwnPendingSecurityPackages(t *testing.T) {
	u := &Updates{Packages: []Package{
		{Name: "openssl", Security: true}, {Name: "libssl3", Security: true},
		{Name: "curl"}, {Name: "-oEvil=1", Security: true}}}
	got := pendingSecurity(u, []string{"libssl3", "curl", "bash", "-oEvil=1", "openssl", "openssl"})
	if !reflect.DeepEqual(got, []string{"libssl3", "openssl"}) {
		t.Fatalf("got %v", got)
	}
	if pendingSecurity(nil, []string{"openssl"}) != nil {
		t.Fatal("no list of its own: nothing to install")
	}
	n, z := 5, 3
	if s := summarize("urgent", &Updates{Pending: &n}, &Updates{Pending: &z}, ""); s != "urgent security fixes: 2 package(s) updated, 3 still pending" {
		t.Fatal(s)
	}
	// Nothing of the grant is pending here any more: no command runs at all.
	p, ran, _ := newTestPatcher(t, false)
	p.Start(&PatchGrant{Run: 21, Level: "urgent", Packages: []string{"openssl"}})
	if s := p.State(); s.State != "ok" || !strings.Contains(s.Summary, "nothing left") || len(*ran) != 0 {
		t.Fatalf("got %+v, ran %v", s, *ran)
	}
	if !has("apt-get") {
		return
	}
	p, ran, reboots := newTestPatcher(t, true)
	p.collector.run = func(string, ...string) (string, int, error) {
		return "Inst openssl [3.5.1-1] (3.5.4-1 Debian-Security:13/stable-security [amd64])\n" +
			"Inst vim [9.1-1] (9.1-2 Debian-Security:13/stable-security [amd64])\n", 0, nil
	}
	p.Start(&PatchGrant{Run: 22, Level: "urgent", Packages: []string{"openssl", "nginx"}, Reboot: false})
	last := (*ran)[len(*ran)-1]
	if !strings.HasSuffix(last, "install --only-upgrade openssl") || strings.Contains(strings.Join(*ran, "\n"), "dist-upgrade") {
		t.Fatalf("ran %v", *ran)
	}
	if s := p.State(); s.State != "ok" || !strings.Contains(s.Summary, "needs a reboot") || *reboots != 0 {
		t.Fatalf("got %+v", s)
	}
}

// Ubuntu's phased updates: apt names what it holds back; they are not pending.
func TestPhasedUpdatesAreHeldBackNotPending(t *testing.T) {
	sim := `Reading package lists...
Calculating upgrade...
The following upgrades have been deferred due to phasing:
  distro-info python3-distro-info
  snapd
The following packages will be upgraded:
  curl
Inst curl [8.5.0-2ubuntu10.6] (8.5.0-2ubuntu10.7 Ubuntu:24.04/noble-updates [amd64])
Conf curl (8.5.0-2ubuntu10.7 Ubuntu:24.04/noble-updates [amd64])`
	if got := parseAptPhased(sim); !reflect.DeepEqual(got, []string{"distro-info", "python3-distro-info", "snapd"}) {
		t.Fatalf("got %v", got)
	}
	if n, _ := parseAptSim(sim); n != 1 {
		t.Fatalf("pending %d", n)
	}
	if parseAptPhased("Inst curl [1] (2 Ubuntu [amd64])") != nil {
		t.Fatal("nothing is phased here")
	}
	// In its sandbox the companion asks in the host's mount namespace, and falls
	// back to asking where it is when that fails.
	c := newCollector()
	var asked []string
	c.hostMounts = true
	c.run = func(name string, args ...string) (string, int, error) {
		asked = append(asked, name)
		if name == "nsenter" {
			if got := strings.Join(args, " "); got != "--target 1 --mount -- apt-get -s -o Debug::NoLocking=true dist-upgrade" {
				t.Fatalf("nsenter %s", got)
			}
			return "", 1, nil
		}
		return "ok", 0, nil
	}
	if out, _, _ := c.aptSim("dist-upgrade"); out != "ok" || !reflect.DeepEqual(asked, []string{"nsenter", "apt-get"}) {
		t.Fatalf("out %q asked %v", out, asked)
	}
}

// The pending count missed what the run's own index refresh brought (Alpine
// 3.24 to 3.25), so the run's output counts too.
func TestTheSummaryCountsWhatThePackageManagerInstalled(t *testing.T) {
	zero := 0
	apk := "Preupgrading:\n(1/2) Upgrading libapk (3.0.9-r0 -> 3.0.11-r0)\n(2/2) Upgrading apk-tools (3.0.9-r0 -> 3.0.11-r0)\n" +
		"( 1/44) Upgrading alpine-baselayout-data (3.7.2-r1 -> 3.8.0-r0)\n  Installing file to etc/group.apk-new\n" +
		"(44/44) Upgrading libpq (18.7-r0 -> 19.0-r1)\nExecuting busybox-1.38.0-r9.trigger\n"
	if s := summarize("full", &Updates{Pending: &zero}, &Updates{Pending: &zero}, apk); s != "all updates: 4 package(s) updated, 0 still pending" {
		t.Fatal(s)
	}
	apt := "Unpacking curl (8.14.1-3) over (8.14.1-2) ...\nSetting up curl (8.14.1-3) ...\nSetting up openssl (3.5.4-1) ...\n"
	if s := summarize("security", nil, nil, apt); s != "security updates: 2 package(s) updated" {
		t.Fatal(s)
	}
	dnf := "Running transaction\n  Upgrading        : curl-8.9.1-2.el9.x86_64     1/4\n  Cleanup          : curl-8.9.1-1.el9.x86_64     3/4\n"
	if n := installed(dnf); n != 1 {
		t.Fatalf("dnf: %d", n)
	}
}
